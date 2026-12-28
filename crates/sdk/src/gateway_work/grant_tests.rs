mod expiry;

use super::*;
use futures::StreamExt;
use hellas_auth::{ProducerSigningKey, PublicKey};
use hellas_authority::model::grant::admin::{WorkControlCommand, WorkControlReply};
use hellas_authority::model::grant::budget::*;
use hellas_client::grant::{GrantSession, GrantTransport};
use hellas_fetch::HttpResource;
use hellas_fetch::http::HttpResponseEvent;
use hellas_fetch::resource::Operation;
use hellas_gateway::{WorkEvent, WorkExecutionBackend, WorkFetchRequest, WorkFetchStream};
use hellas_rpc::output::{AdaptorEvent, OutputEvent};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::Semaphore;
use {
    hellas_authority::test_support::Allowance, hellas_authority::test_support::Capacity,
    hellas_authority::test_support::chat_resource, hellas_authority::test_support::ids,
    hellas_authority::test_support::use_http, hellas_channel::test_support::actors::FRIEND,
    hellas_channel::test_support::actors::ROOT, hellas_channel::test_support::assert_err,
};

use hellas_channel::test_support::backend::{Backend, Completion, Reply};
fn inspect_chat(request: &hellas_rpc::fetch::FetchInput) {
    let http = hellas_fetch::http::HttpFetchRequest::decode(request.body.as_bytes()).unwrap();
    let body: serde_json::Value = serde_json::from_slice(&http.body().unwrap()).unwrap();
    assert_eq!(body["max_tokens"], 6);
    assert_eq!(body["stream_options"]["include_usage"], true);
}

struct Fixture {
    host: crate::test_support::Host,
    gateway: Arc<ExecutorGateway>,
    template: HttpResource,
    remote: crate::test_support::RemoteHost,
}
#[derive(Clone, Copy)]
enum UsageReport {
    Reported,
    Overrun,
}
struct FixtureBuilder {
    two_resources: bool,
    usage: UsageReport,
    budget: u64,
    completion: Completion,
    inspect: Option<fn(&hellas_rpc::fetch::FetchInput)>,
    max_job_millis: Option<u64>,
    transport_key: u8,
    capacity: u16,
    large_fetch_reservations: bool,
    max_in_flight: usize,
    hold_first: bool,
    stop_on_cancel: bool,
}
impl FixtureBuilder {
    /// The backend holds its result until `backend.finish` is released, and a
    /// cancelled execution stops instead of completing.
    fn stopping_on_cancel(mut self) -> Self {
        self.completion = Completion::Notified(Arc::new(tokio::sync::Notify::new()));
        self.stop_on_cancel = true;
        self
    }
    /// The backend holds its first output until `backend.first` is released.
    fn hold_first(mut self) -> Self {
        self.hold_first = true;
        self
    }
    fn max_in_flight(mut self, limit: usize) -> Self {
        self.max_in_flight = limit;
        self
    }
    fn transport_key(mut self, key: u8) -> Self {
        self.transport_key = key;
        self
    }
    fn with_max_job_millis(mut self, millis: u64) -> Self {
        self.max_job_millis = Some(millis);
        self
    }
    fn inspect_request(mut self, inspect: fn(&hellas_rpc::fetch::FetchInput)) -> Self {
        self.inspect = Some(inspect);
        self
    }
    /// The vendor reports more output than the signed cap.
    fn overrunning(mut self) -> Self {
        self.usage = UsageReport::Overrun;
        self
    }
    fn with_budget(mut self, budget: u64) -> Self {
        self.budget = budget;
        self
    }
    fn hold_completion(mut self) -> Self {
        self.completion = Completion::Permits(Arc::new(Semaphore::new(0)));
        self
    }
    async fn build(self) -> Fixture {
        let mut allowance = Allowance::chat(ids::ALLOWANCE, FRIEND).with_limits(vec![Limit::new(
            Meter::OutputTokens,
            Window::Total,
            self.budget,
        )]);
        allowance = allowance.with_concurrency(self.capacity);
        let template = chat_resource("https://private.fixture", 6);
        let resource = &mut allowance.definition.policies[0];
        resource.name = "chat".into();
        if self.large_fetch_reservations {
            // Large permitted prompts and result spools must still admit 24 small requests.
            let [Admission::Fetch { admission }] =
                resource.invocation_policy.admissions.as_mut_slice()
            else {
                panic!("expected a single Fetch admission");
            };
            admission.limits.max_request_body_bytes =
                hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES as u32;
            admission.limits.max_spool_bytes =
                hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES as u64;
        }
        use_http(resource, template.clone());
        if self.two_resources {
            let mut second = resource.clone();
            second.resource =
                hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"second"));
            second.name = "second".into();
            use_http(&mut second, template.clone());
            allowance.definition.policies.push(second);
        }
        let events = Reply::http(
            200,
            "text/event-stream",
            match self.usage {
                UsageReport::Reported => {
                    "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\ndata: [DONE]\n\n"
                }
                UsageReport::Overrun => {
                    "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":99,\"total_tokens\":102}}\n\ndata: [DONE]\n\n"
                }
            },
        );
        if let Some(millis) = self.max_job_millis {
            allowance.definition.max_job_millis = std::num::NonZeroU64::new(millis).unwrap();
        }
        let backend = Backend {
            slots: Arc::new(Semaphore::new(usize::from(self.capacity))),
            finish: self.completion,
            first: self
                .hold_first
                .then(|| Completion::Permits(Arc::new(Semaphore::new(0)))),
            reply: Reply::events(events),
            inspect: self.inspect,
            stop_on_cancel: self.stop_on_cancel,
            ..Backend::default()
        };
        let host = crate::test_support::Host::builder()
            .with_transport_key(self.transport_key)
            .with_allowance(allowance)
            .with_capacity(Capacity::new(self.capacity))
            .with_backend(backend)
            .build()
            .await;
        // Requests share a session over the provider's real transport.
        let remote = host.remote().await;
        let addresses = remote.addresses();
        let transport = GrantTransport::Remote(
            crate::test_support::loopback(iroh::SecretKey::generate(), vec![]).await,
        );
        let options = host.options(addresses);
        let gateway = ExecutorGateway::new(
            options
                .target
                .offer()
                .grant
                .policies
                .iter()
                .enumerate()
                .map(|(index, policy)| {
                    (
                        if index == 0 {
                            "test".into()
                        } else {
                            "second".into()
                        },
                        BackendEntry {
                            target: Ok(crate::node::Target::grant_from_parts(
                                policy.clone(),
                                options.clone(),
                                transport.clone(),
                            )),
                            evaluator: Some(hellas_channel::test_support::channel::evaluator()),
                            max_in_flight: std::num::NonZeroUsize::new(self.max_in_flight).unwrap(),
                        },
                    )
                })
                .collect(),
            Arc::new(ProducerSigningKey::from_secret_bytes([8; 32]).unwrap()),
            hellas_channel::test_support::context(),
        );
        Fixture {
            host,
            gateway,
            template,
            remote,
        }
    }
}
impl Fixture {
    fn backend(&self) -> &GrantTarget {
        self.gateway.backends["test"].grant().unwrap()
    }
    fn transport(&self) -> GrantTransport {
        self.backend().transport.clone().unwrap()
    }
    fn job(&self) -> Job {
        let policy = &self.backend().policy.invocation_policy;
        let input = WorkRequest::Fetch(self.request(None))
            .admitted(policy, hellas_rpc::Assurance::ProducerSigned, false)
            .unwrap();
        Job::from_input(0, input).unwrap()
    }
    fn options(&self) -> &hellas_client::grant::GrantSessionOptions {
        &self.backend().options
    }
    /// Inspect the channel's one retained journal under its proposal mutex.
    async fn session(&self) -> tokio::sync::MappedMutexGuard<'_, GrantSession> {
        let backend = self.backend();
        let mut guard = backend.channel.session.lock().await;
        if guard.is_none() {
            *guard = Some(
                GrantSession::open((*backend.options).clone(), self.transport())
                    .await
                    .unwrap(),
            );
        }
        tokio::sync::MutexGuard::map(guard, |session| session.as_mut().unwrap())
    }
    fn builder() -> FixtureBuilder {
        FixtureBuilder {
            two_resources: false,
            usage: UsageReport::Reported,
            budget: 10,
            completion: Completion::Immediate,
            inspect: None,
            max_job_millis: None,
            transport_key: 5,
            capacity: 2,
            large_fetch_reservations: false,
            max_in_flight: 32,
            hold_first: false,
            stop_on_cancel: false,
        }
    }
    async fn command(&self, command: WorkControlCommand) -> WorkControlReply {
        hellas_authority::grant_service::WorkAdministration::new(
            self.host.world.service.clone(),
            self.host.allowance.max_job_millis,
        )
        .execute(
            &self.host.world.administrator(ROOT).await,
            ids::ROOT_GRANT,
            command,
        )
        .await
        .unwrap()
    }
    async fn http(&self) -> Http {
        Http::serve(
            &self.host,
            &self.gateway,
            routes(&self.gateway.backends["test"], "test"),
        )
        .await
    }

    fn calls(&self) -> usize {
        self.host.backend.calls.load(Ordering::SeqCst)
    }

    async fn reset_grant(&self) {
        self.command(WorkControlCommand::NewGeneration {
            id: ids::ALLOWANCE,
            expected_generation: 0,
        })
        .await;
    }

    async fn quarantined_revision(&self) -> u64 {
        let WorkControlReply::Resource {
            revision,
            quarantined,
        } = self
            .command(WorkControlCommand::InspectResource {
                policy: "chat".into(),
            })
            .await
        else {
            panic!("resource health")
        };
        assert!(quarantined);
        revision
    }

    fn replace_target(
        &self,
        options: hellas_client::grant::GrantSessionOptions,
        reuse: &[&str],
    ) -> Arc<ExecutorGateway> {
        let target = crate::node::Target::grant_from_parts(
            (*self.backend().policy).clone(),
            options,
            self.transport(),
        );
        ExecutorGateway::prepare(
            [(
                "test".into(),
                BackendEntry {
                    target: Ok(target),
                    evaluator: None,
                    max_in_flight: std::num::NonZeroUsize::MIN,
                },
            )]
            .into(),
            self.gateway.signer.clone(),
            self.gateway.jobs.clone(),
            Some(&self.gateway),
            &reuse.iter().map(|s| s.to_string()).collect(),
            &[],
            None,
        )
    }
    async fn shutdown_http(self, http: Http) {
        let listener = http.server.shutdown().await;
        self.shutdown().await;
        listener.unwrap();
    }
    async fn shutdown(self) {
        let drained = self.gateway.drain().await;
        self.remote.shutdown().await;
        drained.unwrap();
    }
    fn request(&self, cap: Option<u64>) -> WorkFetchRequest {
        let mut body = serde_json::json!({"model":"fixture","messages":[],"stream":true});
        if let Some(cap) = cap {
            body["max_tokens"] = cap.into();
        }
        let http = hellas_authority::test_support::http_body(
            &self.template,
            &serde_json::to_vec(&body).unwrap(),
        );
        WorkFetchRequest {
            service: "http".into(),
            method: "fetch".into(),
            body: serde_json::to_vec(&http).unwrap(),
        }
    }
    fn stream(&self, backend: &str, cap: Option<u64>) -> WorkFetchStream {
        let job = crate::test_support::request_job(&self.gateway.jobs);
        self.gateway.fetch(backend, job, self.request(cap)).unwrap()
    }
    async fn result(&self, cap: Option<u64>) -> Result<(), WorkGatewayError> {
        let job = crate::test_support::request_job(&self.gateway.jobs);
        finish(self.gateway.fetch("test", job, self.request(cap))?).await
    }
}
async fn acceptance(stream: &mut WorkFetchStream) -> hellas_auth::Digest {
    let WorkEvent::Accepted(accepted) = stream.next().await.unwrap().unwrap() else {
        panic!("acceptance must precede output")
    };
    hellas_auth::Digest::from_bytes(accepted.commitment_id)
}

/// Read `stream` to its end, which must follow a terminal.
async fn finish(mut stream: WorkFetchStream) -> Result<(), WorkGatewayError> {
    let mut terminal = false;
    while let Some(event) = stream.next().await {
        terminal |= matches!(event?, WorkEvent::Output(event) if event.terminal().is_some());
    }
    assert!(terminal);
    Ok(())
}

/// The gateway names the accepted work and its provider before any output,
/// and hands over the transcript that provider signed: every envelope
/// verifies under the announced key, and the bytes are exactly those the
/// provider's signed result for that work id names.
#[tokio::test]
async fn delivered_transcripts_verify_against_the_accepting_provider() {
    let fixture = Fixture::builder().build().await;
    let mut stream = fixture.stream("test", None);
    let mut events = Vec::new();
    while let Some(event) = stream.next().await {
        events.push(event.unwrap());
    }
    let WorkEvent::Accepted(accepted) = &events[0] else {
        panic!("acceptance must precede output")
    };
    assert!(matches!(
        &events[1],
        WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
            HttpResponseEvent::Head { .. }
        )))
    ));
    let [
        ..,
        WorkEvent::Transcript(transcript),
        WorkEvent::Output(terminal),
    ] = events.as_slice()
    else {
        panic!("the transcript must precede the terminal")
    };
    assert!(terminal.terminal().is_some());
    let provider = PublicKey::Secp256k1(
        hellas_authority::model::grant::records::grant_producer(
            &fixture.options().target.offer().provider,
        )
        .unwrap()
        .to_bytes(),
    );
    assert_eq!(accepted.provider, provider);

    let envelopes = hellas_channel::model::work::decode_transcript(transcript, 4 << 20).unwrap();
    assert!(!envelopes.is_empty());
    for envelope in &envelopes {
        envelope.verify(&provider).unwrap();
    }
    let stranger = ProducerSigningKey::from_secret_bytes([9; 32])
        .unwrap()
        .public_key();
    assert!(envelopes[0].verify(&stranger).is_err());

    let session = fixture.session().await;
    let job = session
        .store()
        .book()
        .job_by_id(hellas_auth::Digest::from_bytes(accepted.commitment_id))
        .expect("the commitment names the accepted job");
    let (result, _) = job.result().expect("the provider signed a result");
    assert_eq!(result.work_id.as_bytes(), &accepted.commitment_id);
    assert_eq!(
        hellas_rpc::ContentRef::for_bytes(transcript),
        hellas_channel::model::work::rpc_content(result.transcript_content)
    );
    drop(session);
    fixture.shutdown().await;
}

#[test]
fn local_fetch_uses_the_selected_cap_and_rejects_a_different_contract() {
    let mut policy = hellas_authority::test_support::policy();
    let http = hellas_authority::test_support::http_body(
        policy.http().unwrap(),
        br#"{"model":"fixture"}"#,
    );
    let request = WorkRequest::Fetch(WorkFetchRequest {
        service: "http".into(),
        method: "fetch".into(),
        body: serde_json::to_vec(&http).unwrap(),
    });
    let admit = |policy: &GrantPolicy| {
        request.admitted(
            &policy.invocation_policy,
            hellas_rpc::Assurance::ProducerSigned,
            true,
        )
    };
    let JobInput::Fetch { request: body, .. } = admit(&policy).unwrap() else {
        panic!("expected Fetch")
    };
    let signed = HttpFetchRequest::decode(&body).unwrap();
    assert_eq!(
        policy.http().unwrap().select(&signed).unwrap().output_cap,
        8
    );

    // Keep the same request and driver but change the outcome contract.
    let local = hellas_rpc::FetchContract::http().unwrap();
    for entry in &mut policy.invocation_policy.admissions {
        if let Admission::Fetch { admission } = entry {
            admission.contract =
                hellas_rpc::FetchContract::new("http-9.9.9", local.driver()).unwrap();
        }
    }
    let Err(error) = admit(&policy) else {
        panic!("an offer of another Fetch contract was admitted");
    };
    assert!(error.to_string().contains("http-9.9.9"), "{error}");
}

#[tokio::test]
async fn resource_repair_precedes_client_signing() {
    let fixture = Fixture::builder()
        .inspect_request(inspect_chat)
        .build()
        .await;
    let config = routes(&fixture.gateway.backends["test"], "test");
    let hellas_gateway::Presentation::Http { targets } = &config[0].presentation else {
        panic!("HTTP route")
    };
    let route = &targets["test"].route;
    assert_eq!(route.max_response_bytes, 4096);
    assert_eq!(route.tls, fixture.template.tls.clone());
    fixture.result(None).await.unwrap();
    assert_eq!(fixture.calls(), 1);
    fixture.shutdown().await;
}

/// A consumer that goes before the terminal no longer wants the result: the
/// gateway asks the provider to cancel the job, the provider's execution
/// stops, and the request's slot is free again while that execution is
/// still winding down, not when a terminal nobody will read arrives. The job
/// ends Failed, charged as a cancelled job is, and the backend stays up.
#[tokio::test]
async fn a_disconnected_consumer_cancels_its_accepted_work() {
    // The cancelled job is charged its reservation; the budget leaves room
    // for the next request.
    let fixture = Fixture::builder()
        .stopping_on_cancel()
        .max_in_flight(1)
        .with_budget(100)
        .build()
        .await;
    let mut stream = fixture.stream("test", None);
    acceptance(&mut stream).await;
    let first = tokio::select! {
        event = stream.next() => event,
        _ = fixture.host.backend.started.notified() => {
            stream.next().await
        }
    }
    .unwrap()
    .unwrap();
    assert!(matches!(
        first,
        WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
            HttpResponseEvent::Head { .. }
        )))
    ));
    assert_eq!(fixture.gateway.backends()[0].in_flight, 1);
    drop(stream);
    // The provider's execution is cancelled, and the slot frees while that
    // execution has not yet returned: its finish gate is still closed.
    let cancelled = async {
        fixture.host.backend.cancelled.notified().await;
        while fixture.gateway.backends()[0].in_flight != 0 {
            tokio::task::yield_now().await;
        }
    };
    tokio::select! {
        () = cancelled => {}
        () = commonware_runtime::Clock::sleep(
            &hellas_channel::test_support::context(),
            Duration::from_secs(10),
        ) => panic!("the dropped request was not cancelled, or kept its slot"),
    }
    fixture.host.backend.finish.release();
    let channel = fixture.session().await.store().channel().id;
    let terminal = async {
        loop {
            let state = fixture.host.world.snapshot().await;
            if let Some(terminal) = state
                .channel(channel)
                .unwrap()
                .job_book()
                .terminals()
                .next()
            {
                break terminal.outcome.outcome;
            }
            tokio::task::yield_now().await;
        }
    };
    assert_eq!(
        terminal.await,
        hellas_authority::work_store::grant::GrantOutcome::Failed
    );
    assert!(!fixture.gateway.backends()[0].down);
    // The next request runs on the same backend and session.
    fixture.host.backend.finish.release();
    fixture.result(None).await.unwrap();
    assert_eq!(fixture.calls(), 2);
    fixture.shutdown().await;
}

#[tokio::test]
async fn requests_above_the_resource_cap_do_not_execute() {
    let fixture = Fixture::builder().build().await;
    assert_err!(fixture.result(Some(7)).await, WorkGatewayError::PreProposal(error) if matches!(*error, WorkGatewayError::Rejected(_)));
    assert_eq!(fixture.calls(), 0);
    // The buyer refuses it before proposing: the backend stays up and the
    // next request runs on the same session.
    assert!(!fixture.gateway.backends()[0].down);
    fixture.result(None).await.unwrap();
    assert_eq!(fixture.calls(), 1);
    fixture.shutdown().await;
}

#[tokio::test]
async fn a_reset_grant_reopens_on_the_next_request() {
    let fixture = Fixture::builder().with_budget(100).build().await;
    fixture.result(None).await.unwrap();
    fixture.reset_grant().await;

    assert_err!(fixture.result(None).await, WorkGatewayError::PreProposal(error) if matches!(*error, WorkGatewayError::Denied(_)));
    fixture.result(None).await.unwrap();
    assert_eq!(fixture.calls(), 2);
    fixture.shutdown().await;
}

#[tokio::test]
async fn paused_terms_are_denied_at_the_gateway() {
    let fixture = Fixture::builder().build().await;
    let WorkControlReply::Status { allowance, .. } = fixture
        .command(WorkControlCommand::Inspect { id: ids::ALLOWANCE })
        .await
    else {
        panic!("allowance status")
    };
    let grant = &fixture.host.allowance;
    let terms = hellas_authority::model::grant::admin::AllowanceTerms {
        policies: grant.policies.iter().map(|p| p.name.clone()).collect(),
        budget: grant.budget,
        max_job_millis: grant.max_job_millis,
        enabled: false,
        allow_account_backed: grant.allow_account_backed,
    };
    fixture
        .command(WorkControlCommand::Revise {
            id: ids::ALLOWANCE,
            expected_revision: allowance.revision,
            terms,
        })
        .await;
    assert_err!(fixture.result(None).await, WorkGatewayError::PreProposal(error) if matches!(*error, WorkGatewayError::Denied(_)));
    assert_eq!(fixture.calls(), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn grant_step_bound_tracks_the_provider_resource_revision() {
    let fixture = Fixture::builder().build().await;
    let mut policy = fixture.host.allowance.policies[0].clone();
    let bound = async || {
        fixture
            .gateway
            .max_steps("test", &crate::test_support::job())
            .await
            .unwrap()
    };
    let initial = policy.invocation_policy.limits.step_bound();
    assert_eq!(bound().await, Some(initial));
    policy.revision.0 += 1;
    policy.invocation_policy.limits.max_steps = initial - 1;
    fixture.host.revise_policy(policy).await;
    assert_eq!(bound().await, Some(initial - 1));
    fixture.shutdown().await;
}

#[tokio::test]
async fn refreshed_https_bounds_are_checked_before_proposal() {
    for change in 0..5 {
        let fixture = Fixture::builder().build().await;
        let mut policy = fixture.host.allowance.policies[0].clone();
        policy.revision.0 += 1;
        let http = terms(&mut policy);
        let operation = &mut http.operations[0];
        match change {
            0 => http.origin = "https://changed.fixture".into(),
            1 => http.tls.as_mut().unwrap().spki_sha256.push("00".repeat(32)),
            2 => {
                operation.profile = Some(hellas_fetch::profile::Profile::OpenaiChatV1 {
                    max_output_tokens: 3,
                })
            }
            3 => operation.path = "/changed".into(),
            _ => operation.max_response_bytes = 128,
        }
        let guard = fixture.backend().channel.session.lock().await;
        let mut stream = fixture.stream("test", Some(6));
        fixture.host.revise_policy(policy).await;
        drop(guard);
        assert!(stream.next().await.unwrap().is_err());
        assert_eq!(fixture.calls(), 0);
        assert_eq!(fixture.session().await.store().next_nonce().unwrap(), 1);
        fixture.shutdown().await;
    }
}

/// The resource terms `policy` binds.
fn terms(policy: &mut GrantPolicy) -> &mut HttpResource {
    policy
        .invocation_policy
        .admissions
        .iter_mut()
        .find_map(|admission| match admission {
            Admission::Fetch { admission } => admission.resource.as_deref_mut(),
            _ => None,
        })
        .map(|resource| &mut resource.terms)
        .unwrap()
}

#[tokio::test]
async fn https_policy_conversion_keeps_models_and_refuses_colliding_local_paths() {
    let fixture = Fixture::builder().build().await;
    let mut policy = fixture.host.allowance.policies[0].clone();
    let template = terms(&mut policy);
    template.operations[0].models = Some(vec!["model-a".into()].into());
    template
        .operations
        .push(Operation::plain("GET", "/health", 0, &[]));
    let targets = |policy: &GrantPolicy| -> Vec<hellas_gateway::HttpTarget> {
        grant_routes(policy, "test", None)
            .unwrap()
            .into_iter()
            .map(|route| match route.presentation {
                hellas_gateway::Presentation::Http { mut targets } => {
                    targets.remove("test").unwrap()
                }
                _ => panic!("an HTTP grant has HTTP routes"),
            })
            .collect()
    };
    // The operation in a wire format is one translated route serving every
    // text protocol; the other operation is its own route.
    let [translated, health] = &targets(&policy)[..] else {
        panic!("two routes")
    };
    assert_eq!(
        translated
            .formats
            .iter()
            .map(|format| format.seller.dialect)
            .collect::<Vec<_>>(),
        [hellas_adaptors::seller::Dialect::OpenaiChat]
    );
    assert_eq!(translated.route.path, "/v1/chat/completions");
    assert_eq!(translated.route.models, Some(vec!["model-a".to_string()]));
    assert_eq!(health.route.path, "/health");
    assert!(health.formats.is_empty() && health.route.models.is_none());
    let mut split = policy.clone();
    let mut second = terms(&mut split).operations[0].clone();
    second.path = "/second/chat/completions".into();
    second.models = Some(vec!["model-b".into()].into());
    terms(&mut split).operations.push(second);
    let both = targets(&split);
    assert_eq!(
        both[0].route.models.as_ref().unwrap(),
        &["model-a", "model-b"]
    );
    assert_eq!(
        both[0].formats[1].route.models.as_ref().unwrap(),
        &["model-b"]
    );
    // Without a profile the operation is opaque HTTP on its own path.
    let operation = &mut terms(&mut policy).operations[0];
    operation.profile = None;
    operation.formats.clear();
    let routes: Vec<_> = targets(&policy)
        .into_iter()
        .map(|target| target.route)
        .collect();
    let restricted = routes
        .iter()
        .find(|route| route.path == "/v1/chat/completions")
        .unwrap();
    assert_eq!(
        restricted.models.as_deref(),
        Some(["model-a".to_string()].as_slice())
    );
    let template = terms(&mut policy);
    let opaque = template.operations[0].clone();
    template.operations = ["/a/v1/chat/completions", "/b/v1/chat/completions"]
        .map(|path| Operation {
            path: path.into(),
            models: None,
            ..opaque.clone()
        })
        .into();
    let result = hellas_gateway::router::router(
        grant_routes(&policy, "test", None).unwrap(),
        fixture.gateway.clone(),
        fixture.gateway.jobs.clone(),
        Default::default(),
    )
    .await;
    assert!(
        matches!(result, Err(hellas_gateway::GatewayError::Routing(error)) if error.0 == "duplicate route key")
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn reused_policy_name_cannot_retarget_an_in_flight_request() {
    let fixture = Fixture::builder().build().await;
    let old = fixture.host.allowance.policies[0].clone();
    let mut renamed = old.clone();
    renamed.revision.0 += 1;
    renamed.name = "old-resource".into();
    let mut replacement = old.clone();
    replacement.resource =
        hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"replacement"));
    let terms = replacement.http().unwrap().clone();
    use_http(&mut replacement, terms);
    let guard = fixture.backend().channel.session.lock().await;
    let mut stream = fixture.stream("test", None);
    let admin = hellas_authority::test_support::common_node::WorkAdmin::new(
        fixture.host.world.service.clone(),
        fixture.host.world.secret(ROOT),
        vec![renamed.clone(), replacement.clone()],
    )
    .await;
    let grant = &fixture.host.allowance;
    admin
        .command(WorkControlCommand::Revise {
            id: ids::ALLOWANCE,
            expected_revision: grant.revision,
            terms: hellas_authority::model::grant::admin::AllowanceTerms {
                policies: vec![replacement.name],
                budget: grant.budget,
                max_job_millis: grant.max_job_millis,
                enabled: true,
                allow_account_backed: grant.allow_account_backed,
            },
        })
        .await
        .unwrap();
    drop(guard);
    assert!(stream.next().await.unwrap().is_err());
    assert_eq!(fixture.calls(), 0);
    assert_eq!(fixture.session().await.store().next_nonce().unwrap(), 1);
    fixture.shutdown().await;
}

struct Http {
    server: crate::test_support::server::Server,
    bearer: String,
    client: reqwest::Client,
}
impl Http {
    async fn serve(
        host: &crate::test_support::Host,
        gateway: &Arc<ExecutorGateway>,
        routes: Vec<hellas_gateway::Route>,
    ) -> Self {
        let access = host.gateway_access().await;
        let bearer = access.bearer();
        let server = crate::test_support::server::serve(
            host.world.service.node(),
            bearer.clone(),
            hellas_gateway::ArchiveOptions {
                directory: host.root.path().join("archive"),
                zdr: true,
            },
            gateway.clone(),
            gateway.jobs.clone(),
            routes,
        )
        .await
        .unwrap();
        Http {
            server,
            bearer,
            client: reqwest::Client::new(),
        }
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .post(format!("http://{}{path}", self.server.address()))
            .bearer_auth(&self.bearer)
    }
    fn chat(&self, path: &str) -> reqwest::RequestBuilder {
        self.post(path)
            .json(&serde_json::json!({"model": "fixture", "stream": true,
            "messages": [{"role": "user", "content": "hi"}]}))
    }
    async fn send(&self) -> reqwest::Response {
        self.chat("/v1/chat/completions").send().await.unwrap()
    }
    async fn status(&self) -> reqwest::StatusCode {
        let response = self.send().await;
        let status = response.status();
        response.bytes().await.unwrap();
        status
    }
}

#[tokio::test]
async fn budget_refusals_map_to_http_too_many_requests() {
    let fixture = Fixture::builder().with_budget(0).build().await;
    let http = fixture.http().await;
    assert_eq!(http.status().await, reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(fixture.calls(), 0);
    fixture.shutdown_http(http).await;
}

#[tokio::test]
async fn repaired_resources_are_usable_through_the_gateway() {
    let fixture = Fixture::builder()
        .overrunning()
        .with_budget(1000)
        .hold_completion()
        .build()
        .await;
    // A vendor output above the signed cap quarantines the resource for
    // everyone, including the result of the job that overran.
    fixture.host.backend.finish.release();
    assert!(fixture.result(None).await.is_err());
    assert_err!(fixture.result(None).await, WorkGatewayError::Denied(error)
        if matches!(error.downcast_ref::<hellas_client::grant::GrantClientError>(),
            Some(hellas_client::grant::GrantClientError::Refused { code: hellas_rpc::pb::work::GrantRefusalCode::Quarantined, .. })));
    assert!(!fixture.gateway.backends()[0].down);
    let http = fixture.http().await;
    assert_eq!(http.status().await, reqwest::StatusCode::FORBIDDEN);
    let revision = fixture.quarantined_revision().await;
    let calls = fixture.calls();
    assert_eq!(calls, 1);
    fixture
        .command(WorkControlCommand::RepairResource {
            policy: "chat".into(),
            expected_revision: revision,
        })
        .await;
    // The repaired resource admits work again. This fixture's vendor overruns
    // once more: its answer streams to the caller before the overrun is known
    // (the usage comes last), then the provider refuses the result, which
    // ends the stream with an error event, and quarantines the resource again.
    let response = http.send().await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    fixture.host.backend.finish.release();
    let body = response.bytes().await.unwrap();
    assert!(String::from_utf8_lossy(&body).contains("\"error\""));
    assert_eq!(fixture.calls() - calls, 1);
    fixture.quarantined_revision().await;
    fixture.shutdown_http(http).await;
}

/// No control timeout bounds a result stream: delivery waits only for its
/// signed job terms, here a first result held past the control timeout.
#[tokio::test]
async fn a_silent_result_outlasts_the_control_timeout() {
    let fixture = Fixture::builder()
        .hold_first()
        .with_max_job_millis(60_000)
        .build()
        .await;
    let control_timeout = fixture.options().control_timeout;
    let mut stream = fixture.stream("test", None);
    acceptance(&mut stream).await;
    commonware_runtime::Clock::sleep(
        &hellas_channel::test_support::context(),
        control_timeout + Duration::from_secs(1),
    )
    .await;
    fixture.host.backend.first.as_ref().unwrap().release();
    finish(stream).await.unwrap();
    fixture.shutdown().await;
}

async fn invoke_gateway_job(
    f: &Fixture,
    job: &Job,
    req: Requester<OutputEvent, WorkGatewayError>,
) -> std::result::Result<crate::execution::Completed, crate::execution::AttemptError> {
    let target = f.gateway.target("test").unwrap();
    let work = WorkRequest::Job(job.input().clone(), job.source_hints().clone());
    target
        .invoke(crate::node::invoke::Run {
            context: f.gateway.jobs.context(),
            request: &work,
            saved_job: None,
            price: None,
            quote: None,
            signer: &f.gateway.signer,
            deadline: None,
            stop: req.stop(),
            proposed: req.job.proposal(),
            observers: req.observers(),
            deliver: Some(req.delivery()),
            attempt: None,
            on_healthy: None,
            generation: None,
        })
        .await
}

#[tokio::test]
async fn queued_requests_wait_without_a_deadline_and_cancel_on_disconnect() {
    let fixture = Fixture::builder().build().await;
    for disconnect in [false, true] {
        let held = fixture.backend().channel.session.lock().await;
        let job = fixture.job();
        let (requester, stream) =
            Requester::<OutputEvent, WorkGatewayError>::new(crate::test_support::job());
        let run = invoke_gateway_job(&fixture, &job, requester.clone());
        tokio::pin!(run);
        assert!(futures::poll!(run.as_mut()).is_pending());
        if disconnect {
            drop(stream);
            // Finish while the other request still owns the mutex.
            assert!(matches!(
                run.await,
                Err(crate::execution::AttemptError::Stopped(
                    crate::execution::RequestStopped::Disconnected
                ))
            ));
            assert_eq!(held.as_ref().unwrap().store().next_nonce().unwrap(), 2);
            drop(held);
        } else {
            drop(held);
            run.await.unwrap();
            drop(requester);
            let events: Vec<_> = futures::StreamExt::collect(stream).await;
            assert!(
                events
                    .iter()
                    .any(|event| matches!(event, Ok(WorkEvent::Transcript(_))))
            );
        }
    }
    assert_eq!(fixture.calls(), 1);
    fixture.shutdown().await;
}

#[tokio::test]
async fn remote_jobs_get_the_configured_deadline_even_on_a_warm_session() {
    let fixture = Fixture::builder()
        .with_max_job_millis(20 * 60_000)
        .build()
        .await;
    drop(fixture.session().await);
    fixture.remote.endpoint.set_alpns(Vec::new());
    let timeout = fixture.options().control_timeout;
    commonware_runtime::Clock::sleep(
        &hellas_channel::test_support::context(),
        timeout + Duration::from_millis(100),
    )
    .await;
    fixture.result(None).await.unwrap();
    let channel = fixture.session().await.store().channel().id;
    let state = fixture.host.world.snapshot().await;
    let terminals: Vec<_> = state
        .channel(channel)
        .unwrap()
        .job_book()
        .terminals()
        .collect();
    let [terminal] = terminals[..] else {
        panic!("one finished job")
    };
    let a = terminal.outcome.authorization;
    let span = a.terminal_deadline_ms.0 - (a.acceptance_deadline_ms.0 - timeout.as_millis() as u64);
    assert!(
        (20 * 60_000 - 1_000..=20 * 60_000).contains(&span),
        "signed {span} ms"
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn disconnect_during_control_does_not_propose() {
    let fixture = Fixture::builder().build().await;
    let node = fixture.host.world.service.node();
    let held = hellas_authority::test_support::hold_writer(&node).await;
    let job = fixture.job();
    let (requester, stream) =
        Requester::<OutputEvent, WorkGatewayError>::new(crate::test_support::job());
    {
        let run = invoke_gateway_job(&fixture, &job, requester.clone());
        tokio::pin!(run);
        assert!(futures::poll!(run.as_mut()).is_pending());
        drop(stream);
        assert!(matches!(
            run.await,
            Err(crate::execution::AttemptError::Stopped(
                crate::execution::RequestStopped::Disconnected
            ))
        ));
    }
    drop(held);
    assert_eq!(fixture.session().await.store().next_nonce().unwrap(), 1);
    assert_eq!(fixture.calls(), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn single_signed_model_responses_route_refuses_stored_continuation() {
    let mut template = chat_resource("https://private.fixture", 6);
    let mut operation = Operation::profiled(
        "/v1/responses",
        hellas_fetch::profile::Profile::OpenaiResponsesV1 {
            max_output_tokens: 6,
        },
        4096,
    );
    operation.max_response_bytes = 4096;
    operation.models = Some(vec!["m".into()].into());
    template.operations = vec![operation];
    let mut allowance = Allowance::chat(ids::ALLOWANCE, FRIEND);
    use_http(&mut allowance.definition.policies[0], template);
    let backend = Backend {
        finish: Completion::Immediate,
        reply: Reply::events(Reply::http(
            200,
            "text/event-stream",
            "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n",
        )),
        ..Backend::default()
    };
    let host = crate::test_support::Host::builder()
        .with_allowance(allowance)
        .with_backend(backend)
        .build()
        .await;
    let remote = host.remote().await;
    let options = host.options(remote.addresses());
    let endpoint = crate::test_support::loopback(iroh::SecretKey::generate(), vec![]).await;
    let gateway = crate::test_support::gateway(
        crate::node::Target::grant_from_parts(
            options.target.offer().grant.policies[0].clone(),
            options,
            GrantTransport::Remote(endpoint),
        ),
        Some(hellas_channel::test_support::channel::evaluator()),
        Arc::new(ProducerSigningKey::from_secret_bytes([8; 32]).unwrap()),
    );
    let http = Http::serve(&host, &gateway, routes(&gateway.backends["test"], "test")).await;
    // A continuation reads a response stored in the owner's account.
    for (body, status) in [
        (
            serde_json::json!({"model":"m", "input":"hi", "max_output_tokens":6}),
            reqwest::StatusCode::OK,
        ),
        (
            serde_json::json!({"model":"m", "input":"hi", "max_output_tokens":6, "previous_response_id":"resp_1"}),
            reqwest::StatusCode::CONFLICT,
        ),
    ] {
        let response = http.post("/v1/responses").json(&body).send().await.unwrap();
        assert_eq!(response.status(), status);
        response.bytes().await.unwrap();
    }
    assert_eq!(host.backend.calls.load(Ordering::SeqCst), 1);
    let listener = http.server.shutdown().await;
    let drained = gateway.drain().await;
    remote.shutdown().await;
    drained.unwrap();
    listener.unwrap();
}

/// A command's grant target runs a job once through the same lifecycle, and
/// a rerun of its attempt delivers the retained result without executing.
#[tokio::test]
async fn the_command_executor_runs_a_grant_once_and_replays_it() {
    grant_handoff(false).await;
}

#[tokio::test]
async fn failed_grant_handoff_can_replay_without_executing_or_reporting_early() {
    grant_handoff(true).await;
}

async fn grant_handoff(fail_first: bool) {
    use crate::engine::Stored;
    use crate::execution::{ExecutionAttempt, RequestStopped, stop_on};
    let template = chat_resource("https://private.fixture", 6);
    let mut allowance = Allowance::chat(ids::ALLOWANCE, FRIEND);
    use_http(&mut allowance.definition.policies[0], template.clone());
    let host = crate::test_support::Host::builder()
        .with_allowance(allowance)
        .with_backend(Backend {
            finish: Completion::Immediate,
            reply: Reply::events(Reply::http(
                200,
                "application/json",
                r#"{"usage":{"prompt_tokens":1,"completion_tokens":1}}"#,
            )),
            ..Backend::default()
        })
        .build()
        .await;
    let options = host.options(vec![]);
    let policy = options.target.offer().grant.policies[0].clone();
    let http = hellas_authority::test_support::http_body(
        &template,
        br#"{"model":"fixture","messages":[],"max_tokens":6}"#,
    );
    let input = WorkRequest::Fetch(WorkFetchRequest {
        service: "http".into(),
        method: "fetch".into(),
        body: serde_json::to_vec(&http).unwrap(),
    })
    .admitted(
        &policy.invocation_policy,
        hellas_rpc::Assurance::ProducerSigned,
        false,
    )
    .unwrap();
    let job = crate::job::Job::from_input(0, input).unwrap();
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("attempt");
    let stored = Stored::selected(&options, policy.resource, &job, &file);
    let stored = stored.await.unwrap();
    let delivered = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let signer = ProducerSigningKey::generate();
    let context = hellas_channel::test_support::context();
    let request = WorkRequest::Job(job.input().clone(), Default::default());
    let run = async |mut attempt: ExecutionAttempt, deadline, fail| {
        let delivered = delivered.clone();
        let completed = crate::node::Target::grant_from_parts(
            policy.clone(),
            options.clone(),
            GrantTransport::Local(host.world.service.clone().into()),
        )
        .invoke(crate::node::invoke::Run {
            context: &context,
            request: &request,
            saved_job: Some(&job),
            price: None,
            quote: None,
            signer: &signer,
            deadline,
            stop: stop_on(std::future::pending()),
            proposed: Default::default(),
            observers: Default::default(),
            deliver: Some(Box::new(move |_| {
                delivered.fetch_add(1, Ordering::SeqCst);
                if fail {
                    return Err(std::io::Error::other("injected handoff failure").into());
                }
                Ok(())
            })),
            attempt: Some(tokio::sync::Mutex::new(&mut attempt)),
            on_healthy: None,
            generation: None,
        })
        .await
        .map_err(ExecutionError::from)?;
        // Only the consumer knows that it kept the result.
        assert!(completed.live.is_none() || !attempt.inspect().await?.reported);
        attempt.reported().await?;
        Ok(completed)
    };
    let open = async || stored.reopen().await.unwrap();
    let first = run(open().await, None, fail_first).await;
    let (work_id, transcript) = if fail_first {
        assert!(matches!(first, Err(ExecutionError::Delivery(_))));
        let attempt = open().await;
        assert!(!attempt.inspect().await.unwrap().reported);
        let (retained, _) = attempt.replay(None).await.unwrap().unwrap();
        (retained.work_id, retained.transcript)
    } else {
        let first = first.unwrap();
        assert!(first.live.is_some());
        (first.work_id, first.transcript)
    };
    // C8: expired replay does not deliver or mark reported.
    assert!(matches!(
        run(open().await, Some(std::time::UNIX_EPOCH), false).await,
        Err(ExecutionError::Stopped(RequestStopped::Deadline))
    ));
    assert_eq!(delivered.load(Ordering::SeqCst), 1);
    let replay = run(open().await, None, false).await.unwrap();
    assert!(replay.live.is_none());
    assert_eq!((replay.work_id, replay.transcript), (work_id, transcript));
    assert_eq!(host.backend.calls.load(Ordering::SeqCst), 1);
    assert_eq!(delivered.load(Ordering::SeqCst), 2);
    assert!(open().await.inspect().await.unwrap().reported);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn two_grant_nodes_fail_over_before_proposal_and_rejoin_on_demand() {
    let provider = |key| {
        Fixture::builder()
            .transport_key(key)
            .with_budget(40)
            .hold_completion()
            .build()
    };
    let first = provider(5).await;
    let second = provider(6).await;
    // The providers need real QUIC timers while the gateway uses a manual clock.
    let network = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(check_grant_failover(first, second, network))
    })
    .await
    .unwrap();
}

async fn failover_gateway(first: &Fixture, second: &Fixture) -> (Arc<ExecutorGateway>, Http) {
    let entry = |fixture: &Fixture| crate::BackendEntry {
        target: fixture.gateway.backends["test"].target.clone(),
        evaluator: None,
        max_in_flight: std::num::NonZeroUsize::new(1).unwrap(),
    };
    let work = ExecutorGateway::new(
        [
            ("first".into(), entry(first)),
            ("second".into(), entry(second)),
        ]
        .into(),
        first.options().signer.clone(),
        hellas_channel::test_support::context(),
    );
    let mut routes = routes(&first.gateway.backends["test"], "first");
    for route in &mut routes {
        route.backends.push("second".into());
        if let hellas_gateway::Presentation::Http { targets } = &mut route.presentation {
            targets.insert("second".into(), targets.values().next().unwrap().clone());
        }
    }
    let http = Http::serve(&first.host, &work, routes).await;
    (work, http)
}

async fn shutdown_failover(
    first: Fixture,
    second: Fixture,
    work: Arc<ExecutorGateway>,
    http: Http,
) {
    let listener = http.server.shutdown().await;
    let drained = work.drain().await;
    first.shutdown().await;
    second.shutdown().await;
    drained.unwrap();
    listener.unwrap();
}

#[tokio::test]
async fn uncertain_grant_write_without_pending_proposal_never_calls_another_provider() {
    let first = Fixture::builder().build().await;
    let second = Fixture::builder().transport_key(6).build().await;
    let (work, http) = failover_gateway(&first, &second).await;
    {
        let mut session = first.session().await;
        assert!(session.store().book().pending_proposal().is_none());
        // The next standing refresh checks the writer before any proposal
        // can set the request's marker.
        session.store_mut().close().await;
    }
    assert_eq!(http.status().await, reqwest::StatusCode::BAD_GATEWAY);
    let backends = work.backends();
    let failed = backends
        .iter()
        .find(|backend| backend.id == "first")
        .unwrap();
    assert!(failed.down, "{backends:?}");
    assert_eq!(
        failed.error,
        Some(hellas_channel::work_store::StorageError::Poisoned.to_string())
    );
    assert_eq!([first.calls(), second.calls()], [0, 0]);
    shutdown_failover(first, second, work, http).await;
}

async fn check_grant_failover(first: Fixture, second: Fixture, network: tokio::runtime::Handle) {
    use hellas_wire::ServiceMarker;

    async fn http<T: Send + 'static>(
        network: &tokio::runtime::Handle,
        operation: impl Future<Output = T> + Send + 'static,
    ) -> T {
        let network = network.clone();
        // Blocking work keeps the gateway clock fixed until the caller gets
        // its response.
        tokio::task::spawn_blocking(move || network.block_on(operation))
            .await
            .unwrap()
    }

    let (work, client) = failover_gateway(&first, &second).await;
    let mut held = Vec::new();
    // Keep the first response open. With the second backend full, the next
    // request must try the previously unavailable first backend on demand.
    for (alpns, calls, down) in [
        (vec![], [0, 1], true),
        (
            vec![hellas_rpc::services::work::Work::ALPN.as_bytes().to_vec()],
            [1, 1],
            false,
        ),
    ] {
        first.remote.endpoint.set_alpns(alpns);
        let request = client.chat(&first.template.operations[0].path);
        let response = http(&network, request.send()).await.unwrap();
        assert_eq!(
            response.status(),
            reqwest::StatusCode::OK,
            "{:?}",
            work.backends()
        );
        assert_eq!([first.calls(), second.calls()], calls);
        let backends = work.backends();
        assert_eq!(
            backends.iter().find(|b| b.id == "first").unwrap().down,
            down
        );
        held.push(response);
    }
    first.host.backend.finish.release();
    second.host.backend.finish.release();
    for response in held {
        http(&network, response.bytes()).await.unwrap();
    }
    shutdown_failover(first, second, work, client).await;
}

#[tokio::test]
async fn a_full_grant_shares_one_connection_and_leaves_control_capacity() {
    let fixture = FixtureBuilder {
        capacity: 24,
        large_fetch_reservations: true,
        ..Fixture::builder()
            .with_max_job_millis(30 * 60_000)
            .with_budget(1_000)
            .max_in_flight(24)
            .stopping_on_cancel()
    }
    .build()
    .await;
    let http = fixture.http().await;
    drop(fixture.session().await);
    fixture.remote.endpoint.set_alpns(Vec::new());
    let mut held = Vec::new();
    for _ in 0..24 {
        let response = http.send().await;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        held.push(response);
    }
    assert_eq!(fixture.calls(), 24);
    assert_eq!(
        http.status().await,
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    drop(held.pop());
    tokio::select! {
        () = fixture.host.backend.cancelled.notified() => {}
        () = commonware_runtime::Clock::sleep(
            &hellas_channel::test_support::context(), Duration::from_secs(10)
        ) => panic!("CancelWork blocked behind open result streams"),
    }
    for _ in 0..24 {
        fixture.host.backend.finish.release();
    }
    for response in held {
        assert!(response.text().await.unwrap().contains("[DONE]"));
    }
    fixture.shutdown_http(http).await;
}

#[tokio::test]
async fn losing_the_grant_connection_cancels_accepted_execution() {
    let fixture = Fixture::builder().stopping_on_cancel().build().await;
    let http = fixture.http().await;
    let response = http.send().await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    fixture.remote.endpoint.close().await;
    tokio::select! {
        () = fixture.host.backend.cancelled.notified() => {}
        () = commonware_runtime::Clock::sleep(&hellas_channel::test_support::context(), Duration::from_secs(10)) =>
            panic!("connection loss left a grant running"),
    }
    drop(response);
    fixture.host.backend.finish.release();
    fixture.shutdown_http(http).await;
}

#[tokio::test]
async fn grant_jobs_overlap_and_finish_after_disconnect() {
    grant_concurrency(false).await;
}

#[tokio::test]
async fn cancelled_grant_delivery_keeps_accepted_work() {
    grant_concurrency(true).await;
}

async fn grant_concurrency(cancel: bool) {
    let fixture = Fixture::builder()
        .max_in_flight(2)
        .with_budget(100)
        .hold_completion()
        .build()
        .await;
    let first_job = crate::test_support::request_job(&fixture.gateway.jobs);
    let mut first = fixture
        .gateway
        .fetch("test", first_job.clone(), fixture.request(None))
        .unwrap();
    let mut second = fixture.stream("test", None);
    let first_id = acceptance(&mut first).await;
    let second_id = acceptance(&mut second).await;
    assert_ne!(first_id, second_id);
    for stream in [&mut first, &mut second] {
        assert!(matches!(
            stream.next().await.unwrap().unwrap(),
            WorkEvent::Output(_)
        ));
    }
    assert_eq!(fixture.calls(), 2);
    assert_eq!(fixture.gateway.backends()[0].in_flight, 2);
    assert!(matches!(
        fixture.gateway.fetch(
            "test",
            crate::test_support::request_job(&fixture.gateway.jobs),
            fixture.request(None)
        ),
        Err(WorkGatewayError::PreProposal(_))
    ));
    {
        let session = fixture.session().await;
        let mut nonces = [first_id, second_id].map(|id| {
            session
                .store()
                .book()
                .job_by_id(id)
                .unwrap()
                .authorization()
                .proposal_nonce
        });
        nonces.sort_unstable();
        assert_eq!(nonces, [1, 2]);
        assert_eq!(session.store().next_nonce().unwrap(), 3);
    }
    if cancel {
        assert!(fixture.gateway.jobs.cancel(first_job.id()));
        assert!(first.next().await.is_none());
    }
    drop(first);
    fixture.host.backend.finish.release();
    fixture.host.backend.finish.release();
    finish(second).await.unwrap();
    fixture.gateway.drain().await.unwrap();
    assert_eq!(fixture.host.backend.slots.available_permits(), 2);
    fixture.remote.shutdown().await;
}

#[tokio::test]
async fn resources_from_one_grant_share_a_sequential_nonce_history() {
    resources_from_one_grant(false).await;
}
#[tokio::test]
async fn resources_from_one_grant_can_execute_concurrently() {
    resources_from_one_grant(true).await;
}
async fn resources_from_one_grant(concurrent: bool) {
    let fixture = FixtureBuilder {
        two_resources: true,
        completion: if concurrent {
            Completion::Permits(Arc::new(Semaphore::new(0)))
        } else {
            Completion::Immediate
        },
        ..Fixture::builder().with_budget(100).max_in_flight(2)
    }
    .build()
    .await;
    let send = |id| fixture.stream(id, None);
    if concurrent {
        let mut first = send("test");
        let mut second = send("second");
        acceptance(&mut first).await;
        acceptance(&mut second).await;
        let next = ExecutorGateway::prepare(
            Default::default(),
            fixture.gateway.signer.clone(),
            fixture.gateway.jobs.clone(),
            Some(&fixture.gateway),
            &["second".into()].into(),
            &[],
            None,
        );
        fixture.gateway.retire(&next).await.unwrap();
        fixture.host.backend.finish.release();
        fixture.host.backend.finish.release();
        futures::try_join!(finish(first), finish(second)).unwrap();
    } else {
        finish(send("test")).await.unwrap();
        finish(send("second")).await.unwrap();
    }
    assert_eq!(fixture.session().await.store().next_nonce().unwrap(), 3);
    assert_eq!(fixture.calls(), 2);
    fixture.shutdown().await;
}

#[tokio::test]
async fn resources_with_different_offer_generations_share_the_current_journal() {
    let mut fixture = FixtureBuilder {
        two_resources: true,
        ..Fixture::builder().with_budget(100)
    }
    .build()
    .await;
    fixture.reset_grant().await;
    fixture.result(None).await.unwrap();

    let options = fixture
        .host
        .options_for_generation(fixture.remote.addresses(), 1);
    let next = fixture.replace_target(options, &["second"]);
    fixture.gateway.retire(&next).await.unwrap();
    fixture.gateway = next;
    fixture.result(None).await.unwrap();
    assert_eq!(fixture.session().await.store().next_nonce().unwrap(), 3);
    fixture.shutdown().await;
}

#[tokio::test]
async fn sharing_a_channel_does_not_reuse_replaced_credentials() {
    let fixture = Fixture::builder().with_budget(100).build().await;
    fixture.result(None).await.unwrap();
    let old = fixture.options();
    let mut options = old.clone();
    options.application = Arc::new(hellas_client::grant::profile::ClientProfile {
        authority: old.application.authority,
        authorization: old.application.authorization,
        credential: hellas_auth::authority::CredentialSecret::from_parts(
            old.application.credential.id(),
            [0; 32],
        ),
        local: None,
    });
    let next = fixture.replace_target(options, &[]);
    let events = next
        .fetch(
            "test",
            crate::test_support::request_job(&next.jobs),
            fixture.request(None),
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert!(
        events.iter().any(Result::is_err),
        "replacement must authenticate its own credential"
    );
    assert_eq!(fixture.calls(), 1);
    next.drain().await.unwrap();
    fixture.shutdown().await;
}

fn routes(backend: &super::BackendRoute, id: &str) -> Vec<hellas_gateway::Route> {
    grant_routes(&backend.grant().unwrap().policy, id, None).unwrap()
}

#[tokio::test]
async fn watch_reports_health_for_every_resource_on_a_shared_grant() {
    let fixture = FixtureBuilder {
        two_resources: true,
        ..Fixture::builder().with_budget(100)
    }
    .build()
    .await;
    let (_, mut events) = fixture.gateway.jobs.watch(|_| ());
    for down in [true, false] {
        fixture
            .gateway
            .backend("test")
            .unwrap()
            .health(down.then(|| "session failed".into()), 0);
        let mut ids = std::collections::BTreeSet::new();
        while let Ok(hellas_gateway::jobs::Event::Backend {
            id, down: observed, ..
        }) = events.try_recv()
        {
            assert_eq!(observed, down);
            ids.insert(id);
        }
        assert_eq!(ids, ["test".into(), "second".into()].into());
        assert!(
            fixture
                .gateway
                .backends()
                .iter()
                .all(|backend| backend.down == down)
        );
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn completed_grants_do_not_fill_the_live_job_table() {
    let fixture = Fixture::builder()
        .with_budget(10_000)
        .with_max_job_millis(30 * 60_000)
        .build()
        .await;
    for n in 1..=260 {
        fixture
            .result(None)
            .await
            .unwrap_or_else(|e| panic!("job {n}: {e:?}"));
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn direct_grant_stop_cancels_accepted_work() {
    use crate::execution::{AttemptError, RequestStopped, stop_on};
    let fixture = Fixture::builder().stopping_on_cancel().build().await;
    let started = fixture.host.backend.started.clone();
    let context = hellas_channel::test_support::context();
    let result = fixture
        .backend()
        .invoke(crate::node::invoke::Run {
            context: &context,
            request: &WorkRequest::Fetch(fixture.request(None)),
            saved_job: None,
            price: None,
            quote: None,
            signer: &fixture.gateway.signer,
            deadline: None,
            stop: stop_on(async move { started.notified().await }),
            proposed: Default::default(),
            observers: Default::default(),
            deliver: None,
            attempt: None,
            on_healthy: None,
            generation: None,
        })
        .await;
    assert!(matches!(
        result,
        Err(AttemptError::Stopped(RequestStopped::Disconnected))
    ));
    let session = fixture.session().await;
    assert_eq!(session.store().book().jobs().len(), 0);
    assert_eq!(session.store().next_nonce().unwrap(), 2);
    drop(session);
    fixture.host.backend.cancelled.notified().await;
    fixture.host.backend.finish.release();
    fixture.shutdown().await;
}
