use super::*;
use crate::{
    Executor, ExecutorHandle, ExecutorSpawnConfig, FetchProviderErrorKind as Kind,
    FetchProviderFuture, HttpResponseHead, executor::ManualClock,
};
use futures_util::{FutureExt as _, stream};
use hellas_auth::{Digest, ProducerSigningKey, authority::ResourceId};
use hellas_channel::{
    test_support::context,
    work::{
        Admitted, BackendFault, PaidProgress, WorkBackend,
        admission::{BackendKey, Cancellation, WorkAdmission},
    },
};
use hellas_fetch::{
    HttpResource, HttpTls, HttpTrustRoots,
    outcome::{Payment, Tokens},
    profile::Profile,
    resource::Operation,
    usage::ExchangeReader,
};
use hellas_rpc::protocol::invocation::output::SignedOutput;
use hellas_rpc::{
    Assurance, OutputEventEnvelope, Retention,
    fetch::build_input_events_with_nonce,
    protocol::invocation::{
        Admission, AdmissionFacts, Limits, PreparedInvocation,
        fetch::{self, FetchProduct, FetchSelection, SharedResource, ending, http_events},
        output::{
            FailureReason::{self, CallerLimit, Execution, Unavailable, UpstreamRejected},
            InvocationOutput,
            Outcome::{self, Failed, Succeeded},
        },
    },
};
use hellas_store::content::{LocalStore, MemoryStore, Reservations, Scope};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::sync::Notify;

const RESOURCE: ResourceId = ResourceId(Digest::from_bytes([3; 32]));

/// One programmed upstream, and what the route did with it.
#[derive(Default)]
struct Upstream {
    unanswered: Option<Kind>,
    headers: Vec<(String, String)>,
    body: Vec<Result<Vec<u8>, Kind>>,
    /// Hold the body open after its programmed chunks.
    stall: bool,
    /// Runs as the body ends.
    at_end: Option<Arc<dyn Fn() + Send + Sync>>,
    sent: Mutex<Vec<CheckedHttpRequest>>,
    started: Notify,
    pulled: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
}
struct CloseOnDrop(Arc<AtomicBool>);
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.store(true, SeqCst);
    }
}
fn error(kind: Kind) -> FetchProviderError {
    match kind {
        Kind::Failed => FetchProviderError::failed("failed"),
        Kind::CallerLimit => FetchProviderError::caller_limit("limit"),
        Kind::Rejected => FetchProviderError::rejected("rejected"),
        Kind::Unavailable => FetchProviderError::unavailable("unavailable"),
    }
}
impl HttpTransport for Upstream {
    fn run(&self, request: CheckedHttpRequest) -> FetchProviderFuture<'_> {
        self.sent.lock().unwrap().push(request);
        self.started.notify_one();
        let (pulled, open) = (self.pulled.clone(), CloseOnDrop(self.closed.clone()));
        let body = self.body.clone().into_iter().map(|c| c.map_err(error));
        let at_end = self.at_end.clone().unwrap_or_else(|| Arc::new(|| ()));
        let rest = if self.stall {
            stream::pending().boxed()
        } else {
            stream::poll_fn(move |_| {
                at_end();
                std::task::Poll::Ready(None)
            })
            .boxed()
        };
        Box::pin(async move {
            if let Some(kind) = self.unanswered {
                return Err(error(kind));
            }
            Ok(FetchProviderResponse {
                head: HttpResponseHead {
                    framing: HttpFraming::Length,
                    dropped_non_ascii: false,
                    status: 200,
                    headers: self.headers.clone(),
                },
                stream: Box::pin(stream::iter(body).chain(rest).inspect(move |_| {
                    let _ = &open;
                    pulled.fetch_add(1, SeqCst);
                })),
            })
        })
    }
}
fn upstream(body: &[&[u8]]) -> Upstream {
    Upstream {
        body: body.iter().map(|chunk| Ok(chunk.to_vec())).collect(),
        ..Default::default()
    }
}
fn unanswered(kind: Kind) -> Upstream {
    Upstream {
        unanswered: Some(kind),
        ..Default::default()
    }
}
fn interrupted(chunks: &[&[u8]], kind: Kind) -> Upstream {
    let mut response = upstream(chunks);
    response.body.push(Err(kind));
    response
}
fn labelled(header: &str, value: &str) -> Upstream {
    Upstream {
        headers: vec![(header.into(), value.into())],
        ..upstream(&[b"ok"])
    }
}
fn stalled() -> Upstream {
    Upstream {
        stall: true,
        ..upstream(&[b"x"])
    }
}
fn route(upstream: &Arc<Upstream>) -> BoundHttpRoute {
    BoundHttpRoute::new("http", "fetch", upstream.clone()).unwrap()
}

fn caller() -> ProducerSigningKey {
    ProducerSigningKey::from_secret_bytes([1; 32]).unwrap()
}
fn provider() -> ProducerSigningKey {
    ProducerSigningKey::from_secret_bytes([2; 32]).unwrap()
}
fn request(max_response_bytes: u32) -> HttpFetchRequest {
    HttpFetchRequest {
        url: "https://example.com/v1".into(),
        method: "POST".into(),
        headers: vec![],
        body_base64: STANDARD.encode([0, 255]),
        tls: Some(HttpTls {
            roots: HttpTrustRoots::WebPki,
            spki_sha256: vec![],
        }),
        max_response_bytes,
    }
}

/// A signed job: open egress, or one sealed operation whose `authorization`
/// the seller fills. Its policy admits the same terms under a second contract.
struct Job {
    policy: InvocationPolicy,
    commitment: String,
    prepared: PreparedInvocation,
}
fn job(
    sealed: bool,
    nonce: u8,
    http: &HttpFetchRequest,
    edit: impl FnOnce(&mut FetchAdmission, &mut Limits),
) -> Job {
    let contract = FetchContract::http().unwrap();
    let other = FetchContract::new(contract.adaptor(), "another-driver").unwrap();
    let (limits, max_output_bytes) = hellas_rpc::http_fetch::response_bounds().unwrap();
    let (target, route, resource) = if sealed {
        let mut operation = Operation::plain("POST", "/v1", 1024, &[]);
        operation.replace = vec!["authorization".into()];
        let other = Operation::plain("POST", "/v2", 1024, &[]);
        let terms = HttpResource {
            origin: "https://example.com".into(),
            tls: http.tls.clone(),
            operations: vec![operation, other],
        };
        (
            FetchTarget::Resource {
                resource: RESOURCE,
                operation: 0,
            },
            FetchRoutePolicy::sealed_route("http", "fetch").unwrap(),
            Some(Box::new(SharedResource {
                resource: RESOURCE,
                terms,
            })),
        )
    } else {
        let open = FetchRoutePolicy::open_fetch(false, vec!["example.com".into()]);
        (FetchTarget::Generic, open, None)
    };
    let mut admission = FetchAdmission {
        resource,
        contract: contract.clone(),
        route,
        limits,
    };
    let mut limits = Limits {
        max_upload_bytes: 1 << 20,
        max_output_bytes,
        max_steps: 1,
        execution_timeout_ms: 30_000,
    };
    edit(&mut admission, &mut limits);
    let policy = InvocationPolicy {
        admissions: [contract.clone(), other]
            .map(|contract| Admission::Fetch {
                admission: FetchAdmission {
                    contract,
                    ..admission.clone()
                },
            })
            .into(),
        limits,
    };
    let events = build_input_events_with_nonce(
        target,
        "http",
        "fetch",
        &serde_json::to_vec(http).unwrap(),
        contract.manifest_id(),
        Assurance::ProducerSigned,
        &caller(),
        Retention::Ephemeral,
        [nonce; 32],
    )
    .unwrap();
    let prepared = fetch::prepare(
        &events,
        &contract,
        provider().public_key(),
        policy.canonical_bytes().unwrap(),
        [nonce; 32],
    )
    .unwrap();
    Job {
        policy,
        commitment: verify_input_events(&events)
            .unwrap()
            .input_commitment
            .digest()
            .to_string(),
        prepared,
    }
}
fn open_job() -> Job {
    bounded_job(|_, _| {})
}
fn bounded_job(edit: impl FnOnce(&mut FetchAdmission, &mut Limits)) -> Job {
    job(false, 1, &request(4096), |fetch, limits| {
        // A sealed route admits bounds an open one must refuse.
        fetch.route = FetchRoutePolicy::sealed_route("http", "fetch").unwrap();
        edit(fetch, limits);
    })
}

fn config(route: Option<BoundHttpRoute>) -> ExecutorSpawnConfig {
    let mut config = ExecutorSpawnConfig::new(Arc::new(provider()), route);
    config.fetch_max_in_flight = 1;
    config
}
async fn executor(route: Option<BoundHttpRoute>) -> ExecutorHandle {
    (Executor::spawn_configured(config(route), context()).await).unwrap()
}
async fn timed_executor(upstream: &Arc<Upstream>, clock: &ManualClock) -> ExecutorHandle {
    let clock = Arc::new(clock.clone());
    let config = config(Some(route(upstream)));
    (Executor::spawn_configured_with_clock(config, clock).await).unwrap()
}
fn manual_clock() -> ManualClock {
    ManualClock(tokio::sync::watch::channel(hellas_channel::test_support::current()).0)
}
fn paid() -> WorkAdmission {
    WorkAdmission::payment(caller().public_key())
}
fn unread() -> PaidProgress {
    Arc::new(|_| Ok(()))
}
async fn execute(
    executor: &ExecutorHandle,
    job: &Job,
    admission: WorkAdmission,
    progress: PaidProgress,
) -> Result<SignedOutput, BackendFault> {
    execute_as(executor, job, job.facts(), admission, progress).await
}
async fn execute_as(
    executor: &ExecutorHandle,
    job: &Job,
    facts: AdmissionFacts,
    admission: WorkAdmission,
    progress: PaidProgress,
) -> Result<SignedOutput, BackendFault> {
    let admitted = job.admitted(facts, admission)?;
    executor.execute_stream(admitted, progress).await
}
impl Job {
    fn admitted(
        &self,
        facts: AdmissionFacts,
        admission: WorkAdmission,
    ) -> Result<Admitted, BackendFault> {
        let store = MemoryStore::new(Reservations::ram(1 << 20));
        Admitted::checked(
            self.prepared.clone(),
            &self.policy,
            facts,
            (LocalStore::Memory(store), Scope::Owner),
            admission,
        )
    }
    fn facts(&self) -> AdmissionFacts {
        (self.policy.admit(&self.prepared, &caller().public_key())).unwrap()
    }
    fn verify(&self, events: &[OutputEventEnvelope]) -> Option<InvocationOutput> {
        let (caller, provider) = (caller().public_key(), provider().public_key());
        self.prepared
            .verify_output(&self.policy, &caller, &provider, events)
            .ok()
            .map(|verified| verified.into_parts().0)
    }
    /// The output's one signed terminal, which is its last event.
    fn completed_once(&self, events: &[OutputEventEnvelope]) -> InvocationOutput {
        let mut twice = events.to_vec();
        twice.push(events.last().unwrap().clone());
        assert!(self.verify(&twice).is_none());
        assert!(self.verify(&events[..events.len() - 1]).is_none());
        self.verify(events).expect("a verifiable output")
    }
}
/// The signed body, or `None` when no head was signed.
fn body(output: &InvocationOutput) -> Option<Vec<u8>> {
    let mut events = http_events(output).unwrap().map(Result::unwrap);
    let HttpResponseEvent::Head { .. } = events.next()? else {
        panic!("a response starts with its head")
    };
    Some(events.fold(Vec::new(), |mut body, event| {
        let HttpResponseEvent::Body { base64 } = event else {
            panic!("one head")
        };
        body.extend(STANDARD.decode(base64).unwrap());
        body
    }))
}

#[tokio::test]
async fn bound_http_route_preserves_caps_cancellation_and_one_terminal() {
    type Case<'a> = (Upstream, u32, Outcome, Option<&'a [u8]>);
    let usage = br#"{"usage":{"prompt_tokens":3,"completion_tokens":2}}"#;
    let mut keys = std::collections::HashSet::new();
    for sealed in [false, true] {
        // A sealed operation signs only the response headers it lists.
        let tag = labelled("x-request-id", "7");
        let label = if sealed {
            (tag, 4096, Failed(Execution), None)
        } else {
            (tag, 4096, Succeeded, Some(b"ok".as_slice()))
        };
        let binary = upstream(&[&[255], &[0, 13]]);
        let leaked = labelled("authorization", "secret");
        let capped = interrupted(&[], Kind::CallerLimit);
        let broken = interrupted(&[b"a"], Kind::Failed);
        let rejected = unanswered(Kind::Rejected);
        let cases: [Case; 10] = [
            (upstream(&[usage]), 4096, Succeeded, Some(usage)),
            (binary, 3, Succeeded, Some(&[255, 0, 13])),
            label,
            (leaked, 4096, Failed(Execution), None),
            (upstream(&[b"a"]), 1, Succeeded, Some(b"a")),
            (upstream(&[b"a", b"b"]), 1, Failed(CallerLimit), Some(b"a")),
            (capped, 1, Failed(CallerLimit), Some(b"")),
            (broken, 9, Failed(Execution), Some(b"a")),
            (rejected, 9, Failed(UpstreamRejected), None),
            (unanswered(Kind::Unavailable), 9, Failed(Unavailable), None),
        ];
        for (index, (upstream, limit, outcome, expected)) in cases.into_iter().enumerate() {
            let http = request(limit);
            let job = job(sealed, keys.len() as u8, &http, |_, _| {});
            let upstream = Arc::new(upstream);
            let executor = executor(Some(route(&upstream))).await;
            let published = Arc::new(AtomicUsize::new(0));
            let (seen, pulled) = (published.clone(), upstream.pulled.clone());
            let progress: PaidProgress = Arc::new(move |_| {
                // A slow reader holds the upstream at the chunk it is reading.
                assert_eq!(pulled.load(SeqCst), seen.fetch_add(1, SeqCst));
                Ok(())
            });
            let events = execute(&executor, &job, paid(), progress).await.unwrap();
            let output = job.completed_once(&events);
            let case = format!("sealed={sealed} case {index}");
            assert_eq!(output.outcome, outcome, "{case}");
            assert_eq!(body(&output).as_deref(), expected, "{case}");
            assert_eq!(published.load(SeqCst), events.len() - 1, "{case}");
            if index == 0 {
                let profile = Profile::OpenaiChatV1 {
                    max_output_tokens: 8,
                };
                let read = ExchangeReader::verified(
                    Some(&profile),
                    sealed,
                    http_events(&output).unwrap(),
                    ending(&output),
                );
                let tokens = Tokens {
                    input: 3,
                    output: 2,
                    ..Default::default()
                };
                assert_eq!(read.unwrap().outcome.payment, Payment::Usage(tokens));
            }
            // The transport got the signed request once, with only the
            // credential names its operation authorises.
            let sent = upstream.sent.lock().unwrap();
            let [sent] = sent.as_slice() else {
                panic!("{case}: sent {} times", sent.len())
            };
            assert_eq!(sent.http(), &http);
            let replaced = sent.credentials().map(|c| c.replace.as_slice());
            let authorised = ["authorization".to_owned()];
            assert_eq!(replaced, sealed.then_some(&authorised[..]));
            assert_eq!(sent.idempotency_key(), job.commitment);
            assert!(keys.insert(sent.idempotency_key()), "{case}");
        }
    }

    // Revoking a grant mid-body ends the upstream and signs one cancellation
    // over the prefix already published.
    let stalled = Arc::new(stalled());
    let executor = executor(Some(route(&stalled))).await;
    let job = open_job();
    let cancel = Cancellation::new();
    let revoke = cancel.clone();
    let published = AtomicUsize::new(0);
    let progress: PaidProgress = Arc::new(move |_| {
        if published.fetch_add(1, SeqCst) == 1 {
            revoke.cancel();
        }
        Ok(())
    });
    let lifetime = Duration::from_secs(30);
    let grant = grant(&executor, &job, lifetime, &cancel, &Arc::default());
    let events = execute(&executor, &job, grant, progress).await.unwrap();
    let output = job.completed_once(&events);
    assert_eq!(output.outcome, Failed(FailureReason::Cancelled));
    assert_eq!(body(&output).unwrap(), b"x");
    assert!(stalled.closed.load(SeqCst));
}

fn grant(
    executor: &ExecutorHandle,
    job: &Job,
    lifetime: Duration,
    cancel: &Cancellation,
    dispatched: &Arc<AtomicBool>,
) -> WorkAdmission {
    let key = BackendKey::of(&job.prepared).unwrap();
    let dispatched = dispatched.clone();
    WorkAdmission::grant(
        executor.try_admit(&key, caller().public_key()).unwrap(),
        hellas_channel::test_support::current() + lifetime,
        cancel.clone(),
        async move {
            dispatched.store(true, SeqCst);
            Ok(())
        },
    )
}

/// Execute `job` under a live grant, which must be refused uncharged.
async fn refused(
    serving: &ExecutorHandle,
    target: &ExecutorHandle,
    job: &Job,
    facts: AdmissionFacts,
) {
    let (dispatched, cancel) = (Arc::default(), Cancellation::new());
    let admission = grant(serving, job, Duration::from_secs(30), &cancel, &dispatched);
    assert!(
        execute_as(target, job, facts, admission, unread())
            .await
            .is_err()
    );
    assert!(!dispatched.load(SeqCst), "a refused grant was charged");
}

#[tokio::test]
async fn impossible_or_widened_fetch_limits_are_refused_before_dispatch() {
    let idle = Arc::new(upstream(&[b"ok"]));
    let executor = executor(Some(route(&idle))).await;
    for job in [
        bounded_job(|fetch, _| fetch.limits.max_encoded_result_frame = 1),
        bounded_job(|fetch, _| fetch.limits.max_spool_bytes = 1),
    ] {
        refused(&executor, &executor, &job, job.facts()).await;
        assert!(execute(&executor, &job, paid(), unread()).await.is_err());
    }
    let job = open_job();
    let mut wider = job.facts();
    wider.limits.max_output_bytes += 1;
    refused(&executor, &executor, &job, wider).await;
    assert!(idle.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_unserved_fetch_is_refused_before_its_grant_is_charged() {
    let idle = Arc::new(upstream(&[]));
    let serving = executor(Some(route(&idle))).await;
    let bind = |service, method| BoundHttpRoute::new(service, method, idle.clone()).unwrap();
    let mut unsupported = route(&idle);
    unsupported.environment = ContentId::from_bytes([9; 32]);
    let job = open_job();
    let key = BackendKey::of(&job.prepared).unwrap();
    for (route, reservable) in [
        (None, false),
        (Some(bind("other", "fetch")), false),
        (Some(bind("http", "other")), false),
        // Reservation names no manifest; dispatch does.
        (Some(unsupported), true),
    ] {
        let target = executor(route).await;
        let admitted = target.try_admit(&key, caller().public_key());
        assert_eq!(admitted.is_ok(), reservable);
        drop(admitted);
        assert_eq!(target.reserve(&key).await.is_ok(), reservable);
        refused(&serving, &target, &job, job.facts()).await;
    }
    assert!(idle.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dispatch_is_bound_to_the_signed_contract_operation_and_header_policy() {
    let upstream = Arc::new(labelled("x-request-id", "7"));
    let executor = executor(Some(route(&upstream))).await;
    let sealed = |label: Option<&str>| {
        job(true, 1, &request(4096), |fetch, _| {
            let terms = &mut fetch.resource.as_mut().unwrap().terms;
            let headers = &mut terms.operations[0].response_headers;
            headers.extend(label.map(Into::into));
        })
    };
    let plain = sealed(None);
    let selected = |job: &Job, edit: fn(&mut FetchSelection)| {
        let mut selection = job.facts().fetch().unwrap();
        edit(&mut selection);
        (job.policy.accepted_fetch(&job.prepared, selection)).unwrap()
    };
    let other_contract = selected(&plain, |selection| selection.admission = 1);
    refused(&executor, &executor, &plain, other_contract).await;
    let other_operation = selected(&plain, |selection| {
        let FetchProduct::Resource { operation, .. } = &mut selection.product else {
            panic!("a sealed operation")
        };
        *operation = 1;
    });
    refused(&executor, &executor, &plain, other_operation).await;
    // Only the sealed route differs between the two admissions.
    let mut routes = sealed(None);
    for (service, method) in [("other", "fetch"), ("http", "other")] {
        let Admission::Fetch { mut admission } = routes.policy.admissions[0].clone() else {
            unreachable!()
        };
        admission.route = FetchRoutePolicy::sealed_route(service, method).unwrap();
        routes.policy.admissions[1] = Admission::Fetch { admission };
        routes.prepared.application_policy =
            hellas_rpc::JsonBytes(routes.policy.canonical_bytes().unwrap());
        let other_route = selected(&routes, |selection| selection.admission = 1);
        refused(&executor, &executor, &routes, other_route).await;
    }
    // The same operation under another header policy is another admission.
    let labels = sealed(Some("x-request-id"));
    refused(&executor, &executor, &labels, plain.facts()).await;
    assert!(upstream.sent.lock().unwrap().is_empty());
    for (job, outcome) in [
        (&plain, Outcome::Failed(FailureReason::Execution)),
        (&labels, Outcome::Succeeded),
    ] {
        let events = execute(&executor, job, paid(), unread()).await.unwrap();
        assert_eq!(job.completed_once(&events).outcome, outcome);
    }
}

#[tokio::test]
async fn a_retried_submission_keeps_its_idempotency_key() {
    let upstream = Arc::new(upstream(&[b"ok"]));
    let executor = executor(Some(route(&upstream))).await;
    let job = open_job();
    for _ in 0..2 {
        let events = execute(&executor, &job, paid(), unread()).await.unwrap();
        assert!(job.completed_once(&events).is_success());
    }
    let sent = upstream.sent.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|r| r.idempotency_key() == job.commitment));
}

/// The last pull and the assembly after it can outlive the work's authority.
#[tokio::test]
async fn cancellation_or_expiry_at_the_end_of_the_body_never_signs_success() {
    type Ending = fn(&Cancellation, &ManualClock);
    let expire: Ending = |_, clock| clock.0.send_modify(|now| *now += Duration::from_secs(30));
    let cancel_without_budget: Ending = |cancel, _| {
        // Drain Tokio's u8 budget in this final poll, without yielding.
        assert!((0..=u8::MAX).any(|_| tokio::task::consume_budget().now_or_never().is_none()));
        cancel.cancel();
    };
    for (at_end, reason) in [
        (expire, FailureReason::ExecutionTimeout),
        (|cancel, _| cancel.cancel(), FailureReason::Cancelled),
        (cancel_without_budget, FailureReason::Cancelled),
    ] {
        let (cancel, clock) = (Cancellation::new(), manual_clock());
        let (revoke, late) = (cancel.clone(), clock.clone());
        let upstream = Arc::new(Upstream {
            at_end: Some(Arc::new(move || at_end(&revoke, &late))),
            ..upstream(&[b"a"])
        });
        let executor = timed_executor(&upstream, &clock).await;
        let job = open_job();
        let lifetime = Duration::from_secs(3600);
        let grant = grant(&executor, &job, lifetime, &cancel, &Arc::default());
        let events = execute(&executor, &job, grant, unread()).await.unwrap();
        let output = job.completed_once(&events);
        assert_eq!(output.outcome, Outcome::Failed(reason));
        assert_eq!(body(&output).unwrap(), b"a");
    }
}

fn project(upstream: &Arc<Upstream>) -> Projection {
    project_within(upstream, open_job())
}
fn project_within(upstream: &Arc<Upstream>, job: Job) -> Projection {
    let admitted = job.admitted(job.facts(), paid()).unwrap();
    route(upstream).admit(&admitted).unwrap().response
}

/// An upstream that never answers did no work, and says so itself; one that
/// fails after its head is evidence against the provider.
#[tokio::test]
async fn upstream_failures_before_any_output_are_unavailable() {
    let silent = Arc::new(unanswered(Kind::Unavailable));
    let failure = project(&silent).next().await.unwrap_err();
    assert_eq!(failure.kind(), Kind::Unavailable);
    let mut response = project(&Arc::new(interrupted(&[], Kind::Failed)));
    assert!(matches!(response.next().await, Ok(Projected::Event(_))));
    assert_eq!(response.next().await.unwrap_err().kind(), Kind::Failed);
}

#[tokio::test]
async fn projection_pulls_exact_bytes_on_demand_and_closes_on_drop_or_terminal() {
    let binary: &[&[u8]] = &[&[0, 255, 1], &[9, 8]];
    for (stall, chunks) in [(false, binary), (true, &[b"a".as_slice(), b"b", b"c"])] {
        let upstream = Arc::new(Upstream {
            stall,
            ..upstream(chunks)
        });
        let mut response = project(&upstream);
        let head = HttpResponseEvent::Head {
            dropped_non_ascii: false,
            status: 200,
            headers: vec![],
        };
        let bodies = chunks.iter().map(|bytes| HttpResponseEvent::Body {
            base64: STANDARD.encode(bytes),
        });
        for (pulled, expected) in std::iter::once(head).chain(bodies).enumerate() {
            assert_eq!(response.next().await.unwrap(), event(expected).unwrap());
            // The body is ready but a paused reader authorizes no more pulls.
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            assert_eq!(upstream.pulled.load(SeqCst), pulled);
        }
        if stall {
            assert!(!upstream.closed.load(SeqCst));
            drop(response);
            assert!(upstream.closed.load(SeqCst));
        } else {
            let terminal = encode_http_terminal(HttpFraming::Length).unwrap();
            assert_eq!(
                response.next().await.unwrap(),
                Projected::Terminal(terminal)
            );
            assert!(upstream.closed.load(SeqCst));
            assert!(response.next().await.is_err());
        }
    }
}

/// An upstream that writes one byte at a time: half the events leave as they
/// come, the others share what is left, and an error follows what came before.
#[tokio::test]
async fn many_small_pieces_are_joined_to_fit_the_signed_events() {
    let whole = ["a", "b", "c", "d", "e", "f", "g", "h"].map(str::as_bytes);
    for (upstream, events, pieces, failure) in [
        (
            upstream(&whole),
            6,
            ["a", "b", "cde", "fgh"].as_slice(),
            None,
        ),
        (upstream(&whole), 3, &["abcdefgh"], None),
        (
            interrupted(&whole[..4], Kind::Failed),
            6,
            &["a", "b", "cd"],
            Some(Kind::Failed),
        ),
    ] {
        let edit =
            |fetch: &mut FetchAdmission, _: &mut Limits| fetch.limits.max_output_events = events;
        let job = job(false, 1, &request(8), edit);
        let mut response = project_within(&Arc::new(upstream), job);
        assert!(matches!(response.next().await, Ok(Projected::Event(_))));
        for piece in pieces {
            let base64 = STANDARD.encode(piece);
            let expected = event(HttpResponseEvent::Body { base64 }).unwrap();
            assert_eq!(response.next().await.unwrap(), expected);
        }
        match (response.next().await, failure) {
            (Ok(Projected::Terminal(_)), None) => {}
            (Err(error), Some(kind)) => assert_eq!(error.kind(), kind),
            (end, _) => panic!("{end:?}"),
        }
    }
}

/// One running job holds the only worker; grants queue behind it uncharged.
#[tokio::test]
async fn a_queued_grant_that_ends_is_never_charged() {
    let upstream = Arc::new(stalled());
    let executor = executor(Some(route(&upstream))).await;
    let running = executor.clone();
    let mut first =
        tokio::spawn(async move { execute(&running, &open_job(), paid(), unread()).await });
    tokio::select! {
        ended = &mut first => panic!("the first job ended early: {ended:?}"),
        () = upstream.started.notified() => {}
    }
    let job = open_job();
    for revoked in [true, false] {
        let (dispatched, cancel) = (Arc::default(), Cancellation::new());
        let lifetime = Duration::from_secs(if revoked { 30 } else { 0 });
        let admission = grant(&executor, &job, lifetime, &cancel, &dispatched);
        let mut second = Box::pin(execute(&executor, &job, admission, unread()));
        if revoked {
            assert!(futures_util::poll!(&mut second).is_pending());
            cancel.cancel();
        }
        assert!(second.await.is_err());
        assert!(!dispatched.load(SeqCst), "a queued grant was charged");
        assert_eq!(upstream.sent.lock().unwrap().len(), 1);
    }
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert!(upstream.closed.load(SeqCst));
}

#[tokio::test]
async fn a_silent_provider_ends_exactly_at_its_execution_timeout() {
    let (upstream, clock) = (Arc::new(stalled()), manual_clock());
    let executor = timed_executor(&upstream, &clock).await;
    let job = open_job();
    let mut running = Box::pin(execute(&executor, &job, paid(), unread()));
    tokio::select! {
        ended = &mut running => panic!("the job ended early: {ended:?}"),
        () = upstream.started.notified() => {}
    }
    let advance = |by| clock.0.send_modify(|now| *now += Duration::from_millis(by));
    advance(29_999);
    assert!(futures_util::poll!(&mut running).is_pending());
    advance(1);
    let output = job.completed_once(&running.await.unwrap());
    let timeout = Outcome::Failed(FailureReason::ExecutionTimeout);
    assert_eq!(output.outcome, timeout);
    assert_eq!(upstream.sent.lock().unwrap().len(), 1);
    assert!(upstream.closed.load(SeqCst));
}

/// No signature may be spent on a terminal or prefix we cannot deliver.
#[tokio::test]
async fn output_bounds_are_checked_before_the_terminal_is_signed() {
    type Edit<'a> = &'a dyn Fn(&mut FetchAdmission, &mut Limits);
    // A large body makes the grant's event charge dominate CBOR and heap size.
    let executor = executor(Some(route(&Arc::new(upstream(&[&[7; 3072]]))))).await;
    let run = async |edit: Edit| {
        let job = bounded_job(edit);
        let dispatched = Arc::default();
        let admission = grant(
            &executor,
            &job,
            Duration::from_secs(30),
            &Cancellation::new(),
            &dispatched,
        );
        let events = execute(&executor, &job, admission, unread()).await.unwrap();
        assert!(dispatched.load(SeqCst));
        (job.completed_once(&events), events)
    };
    let (output, events) = run(&|_, _| {}).await;
    assert!(output.is_success());
    let charges = events.iter().map(|e| 2 * e.payload().len() as u64 + 1024);
    let frame = charges.clone().max().unwrap() as u32;
    let spool = charges.sum::<u64>();
    // Two framed events, and the terminal.
    let terminal = encode_http_terminal(HttpFraming::Length).unwrap();
    let bytes = (output.artifacts[0].bytes.as_bytes().len() - 8 + terminal.len()) as u64;
    for short in [0, 1] {
        let bounds: [Edit; 4] = [
            &|fetch, _| fetch.limits.max_output_events = 3 - short,
            &|fetch, _| fetch.limits.max_encoded_result_frame = frame - short,
            &|fetch, _| fetch.limits.max_spool_bytes = spool - u64::from(short),
            &|_, limits| limits.max_output_bytes = bytes - u64::from(short),
        ];
        for (index, edit) in bounds.into_iter().enumerate() {
            let outcome = if short == 0 {
                Outcome::Succeeded
            } else {
                Outcome::Failed(FailureReason::OutputLimit)
            };
            assert_eq!(
                run(edit).await.0.outcome,
                outcome,
                "bound {index} - {short}"
            );
        }
    }
    // A head that fits alone, with no room for a failure after it, stays unsigned.
    let head = events[0].retained_heap_bytes().unwrap() + 4 * size_of::<OutputEventEnvelope>();
    let (output, _) = run(&|fetch, _| fetch.limits.max_spool_bytes = head as u64).await;
    assert_eq!(output.outcome, Outcome::Failed(FailureReason::OutputLimit));
    assert!(output.artifacts.is_empty());
}
