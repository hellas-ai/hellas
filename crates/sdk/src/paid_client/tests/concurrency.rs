use super::*;
use crate::test_support::{BODY, PRICE, PaidFixture};
use hellas_channel::work::{Admitted, BackendFault, WorkBackend, admission::WorkPermit};
use hellas_channel::work_close::CloseChannel as _;
use hellas_rpc::output::OutputEvent;
use hellas_rpc::services::work::Work;
use tokio::sync::{Mutex, Semaphore, mpsc};

async fn client_content(client: &mut ClientService) -> hellas_store::content::DiskStore {
    let mut endpoint = client.client().await.unwrap();
    endpoint.store().await.unwrap().content_store()
}

struct Controlled {
    backend: hellas_channel::test_support::backend::Backend,
    started: mpsc::UnboundedSender<usize>,
    sequence: std::sync::atomic::AtomicUsize,
    gates: [Arc<Semaphore>; 3],
}
impl WorkBackend for Controlled {
    fn try_admit(
        &self,
        backend: &hellas_channel::work::admission::BackendKey,
        _caller: hellas_auth::PublicKey,
    ) -> std::result::Result<WorkPermit, BackendFault> {
        self.backend.try_admit(backend, _caller)
    }
    async fn execute(
        &self,
        input: Admitted,
    ) -> std::result::Result<Vec<hellas_rpc::OutputEventEnvelope>, BackendFault> {
        let index = self.sequence.fetch_add(1, Ordering::SeqCst);
        self.started.send(index).unwrap();
        self.gates[index].acquire().await.unwrap().forget();
        if index == 2 {
            use hellas_rpc::protocol::invocation::output::{FailureReason, OutputStream};
            let backend = hellas_channel::work::admission::BackendKey::of(input.invocation())?;
            let caller = input.invocation().request.runner_public_key;
            let (prepared, _, _, admission) = input
                .reserve(async { self.try_admit(&backend, caller) })
                .await?
                .into_parts_and_admission();
            let _running = admission
                .dispatch(hellas_channel::test_support::current())
                .await?;
            return Ok(
                OutputStream::new(&prepared.request, &self.backend.signer, 65536)
                    .unwrap()
                    .fail(FailureReason::Execution)
                    .unwrap()
                    .1,
            );
        }
        self.backend.execute(input).await
    }
}

pub(super) async fn serve_channel(
    fixture: &PaidFixture,
    endpoint: &Endpoint,
    mount: crate::paid_provider::MountedWork,
    provider: &hellas_channel::work::WorkService,
) -> (Endpoint, Arc<ProviderDialer>, tokio::task::JoinHandle<bool>) {
    let server = Endpoint::builder(presets::Minimal)
        .alpns(vec![Work::ALPN.as_bytes().to_vec()])
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    mount
        .mount(
            hellas_wire::peers::PeerId::from_bytes(*endpoint.id().as_bytes()),
            provider,
        )
        .await
        .unwrap();
    let mount =
        crate::work_router::WorkRouter::payment(mount, hellas_channel::test_support::context());
    let (bundle, producer) = enrollment(server.id());
    let trust = hellas_client::ProviderTrustAnchor::new(
        bundle.content_id(),
        Assurance::ProducerSigned,
        Default::default(),
        crate::identity::assertion_counters(fixture.root.path()),
    );
    let serving = tokio::spawn({
        let server = server.clone();
        async move {
            let Some(incoming) = server.accept().await else {
                return false;
            };
            let transport = IrohTransport::new(incoming.await.unwrap());
            let handler = Arc::new(
                mount
                    .accept_iroh(
                        &transport,
                        crate::test_identity::OpenProof(bundle, producer),
                    )
                    .await
                    .unwrap(),
            );
            let mut calls = tokio::task::JoinSet::new();
            while let Ok(Some(inbound)) = transport.accept().await {
                let handler = handler.clone();
                calls.spawn(async move {
                    let _ = hellas_wire::Dispatcher::<IrohTransport>::dispatch(&*handler, inbound)
                        .await;
                });
            }
            calls.join_all().await;
            true
        }
    });
    let dialer = Arc::new(ProviderDialer::new(
        server.id(),
        server.bound_sockets(),
        endpoint.clone(),
        trust,
        std::sync::Arc::new(hellas_channel::test_support::context()),
    ));
    (server, dialer, serving)
}

#[tokio::test]
async fn paid_jobs_collect_concurrently_and_pay_in_completion_order() {
    paid_concurrency(false).await;
}

#[tokio::test]
async fn cancelling_delivery_keeps_paid_work_and_credit_accounting() {
    paid_concurrency(true).await;
}

async fn paid_concurrency(cancel: bool) {
    async {
        let fixture = PaidFixture::new();
        let (mut client, provider) = fixture.services().await;
        let (started, mut starts) = mpsc::unbounded_channel();
        let gates = std::array::from_fn(|_| Arc::new(Semaphore::new(0)));
        let mount = crate::paid_provider::MountedWork::with_backend(Controlled {
            backend: hellas_channel::test_support::backend::Backend {
                slots: Arc::new(Semaphore::new(2)),
                finish: hellas_channel::test_support::backend::Completion::Immediate,
                ..Default::default()
            },
            started,
            sequence: Default::default(),
            gates: gates.clone(),
        });
        let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[1; 32]))
            .await
            .unwrap();
        let (server, dialer, serving) = serve_channel(&fixture, &endpoint, mount, &provider).await;
        let content = client_content(&mut client).await;
        let session = Arc::new(Mutex::new(PaidWorkSession {
            provider_assurance: Assurance::ProducerSigned,
            setup_id: fixture.proposal.setup_id(),
            args: PaidWorkOptions {
                content,
                config: fixture.config.clone(),
                provider: crate::test_support::address(server.id()),
                provider_addrs: server.bound_sockets(),
                apple_policy: Default::default(),
                assurance: Assurance::ProducerSigned,
                expected_price: PRICE,
                acceptance: Default::default(),
                timeout: None,
                context: std::sync::Arc::new(hellas_channel::test_support::context()),
            },
            descriptor: fixture.descriptor.clone(),
            policy: fixture.policy.clone(),
            dialer,
            client,
            observer: None,
        }));
        let job = crate::job::Job::fetch(
            hellas_rpc::fetch::FetchTarget::Generic,
            PRICE,
            hellas_rpc::FetchContract::http().unwrap(),
            "openai".into(),
            "responses".into(),
            BODY.to_vec(),
            Assurance::ProducerSigned,
        )
        .unwrap();
        let key = ProducerSigningKey::from_secret_bytes([1; 32]).unwrap();
        let jobs = crate::test_support::jobs();
        let mut request_jobs = Vec::new();
        let mut tasks = Vec::new();
        let mut streams = Vec::new();
        for index in 0..2 {
            let mut delivery = session
                .lock()
                .await
                .sign_job(&job, &key, None)
                .await
                .unwrap();
            delivery.propose(&job).await.unwrap();
            let request_job = crate::test_support::request_job(&jobs);
            request_jobs.push(request_job.clone());
            let (requester, mut stream) = crate::gateway_work::Requester::<
                OutputEvent,
                hellas_gateway::WorkGatewayError,
            >::new(request_job);
            tasks.push(tokio::spawn({
                let session = session.clone();
                async move {
                    let result = delivery
                        .collect(
                            Some(&requester.progress()),
                            Some(&requester.accepted()),
                            None,
                        )
                        .await
                        .unwrap();
                    session.lock().await.pay(result).await.unwrap()
                }
            }));
            assert!(matches!(
                stream.next().await.unwrap().unwrap(),
                hellas_gateway::WorkEvent::Accepted(_)
            ));
            streams.push(stream);
            assert_eq!(starts.recv().await.unwrap(), index);
        }
        session
            .lock()
            .await
            .with_state(|state| {
                assert_eq!(state.proposal_nonce_high_water(hellas_kernel::Side::A), 2);
                let mut nonces = state
                    .jobs()
                    .map(|j| j.authorization().proposal_nonce)
                    .collect::<Vec<_>>();
                nonces.sort_unstable();
                assert_eq!(nonces, [1, 2]);
                assert_eq!(
                    state.ledger(hellas_kernel::Side::A).credited_cumulative(),
                    0
                );
                assert_eq!(
                    state.jobs().map(|j| j.authorization().price).sum::<u64>(),
                    2 * PRICE
                );
            })
            .await
            .unwrap();
        // Cancellation and disconnect both leave collection and settlement owned.
        let mut first_stream = streams.remove(0);
        if cancel {
            assert!(jobs.cancel(request_jobs[0].id()));
            assert!(first_stream.next().await.is_none());
        }
        drop(first_stream);
        gates[1].add_permits(1);
        let second = tasks.pop().unwrap().await.unwrap();
        assert_eq!(second.credited_cumulative, PRICE);
        provider
            .with_state(|state| {
                assert_eq!(
                    state.ledger(hellas_kernel::Side::A).credited_cumulative(),
                    PRICE
                );
                assert_eq!(state.jobs().count(), 1);
            })
            .await
            .unwrap();
        // A signed execution failure terminates its own job without payment.
        let delivery =
            crate::daemon::testing::accepted_job(&*session.lock().await, &job, &key).await;
        assert_eq!(starts.recv().await.unwrap(), 2);
        gates[2].add_permits(1);
        assert!(matches!(
            delivery.collect(None, None, None).await,
            Err(PaidClientError::InvocationFailed { .. })
        ));
        session
            .lock()
            .await
            .with_state(|state| {
                assert_eq!(state.proposal_nonce_high_water(hellas_kernel::Side::A), 3);
                assert_eq!(
                    state.ledger(hellas_kernel::Side::A).credited_cumulative(),
                    PRICE
                );
                assert_eq!(state.jobs().count(), 1);
                assert_eq!(state.terminals().count(), 2);
            })
            .await
            .unwrap();
        gates[0].add_permits(1);
        let first = tasks.pop().unwrap().await.unwrap();
        assert_ne!(first.work_id, second.work_id);
        assert_eq!(first.credited_cumulative, 2 * PRICE);
        provider
            .with_state(|state| {
                assert_eq!(
                    state.ledger(hellas_kernel::Side::A).credited_cumulative(),
                    2 * PRICE
                );
                assert_eq!(state.jobs().count(), 0);
                assert_eq!(state.terminals().count(), 3);
            })
            .await
            .unwrap();
        session.lock().await.shutdown().await;
        drop(session);
        endpoint.close().await;
        server.close().await;
        assert!(serving.await.unwrap());
    }
    .await;
}

#[tokio::test]
async fn funded_capacity_refuses_before_signing_or_consuming_a_nonce() {
    use hellas_rpc::pb::work::{AcceptWorkResponse, WorkAccepted, accept_work_response};
    let fixture = PaidFixture::new();
    let mut client = fixture.client().await;
    let limit = client
        .with_state(|state| state.channel().payment_terms().side[state.side().index()].cap / PRICE)
        .await
        .unwrap();
    let content = empty_content();
    for nonce in 1..=limit {
        client.propose(&fixture.proposal(), &content).await.unwrap();
        let id = client
            .with_state(|state| {
                assert_eq!(
                    state.proposal_nonce_high_water(hellas_kernel::Side::A),
                    nonce
                );
                state.job_book().pending_proposal().unwrap()
            })
            .await
            .unwrap();
        // Co-sign without executing: every open job must keep its reservation.
        let signature = crate::test_support::signer(2).sign(
            fixture
                .descriptor
                .channel()
                .job_consent(id, hellas_kernel::Side::B),
        );
        client
            .client()
            .await
            .unwrap()
            .accepted(&AcceptWorkResponse {
                outcome: Some(accept_work_response::Outcome::Accepted(WorkAccepted {
                    work_id: id.as_bytes().to_vec(),
                    provider_signature: signature.as_bytes().to_vec(),
                })),
            })
            .await
            .unwrap();
    }
    let error = client
        .propose(&fixture.proposal(), &content)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        hellas_channel::work::ProposeError::Store(
            hellas_channel::work_store::WorkStoreError::Channel(
                hellas_channel::work_store::ChannelStateError::OverCredit { .. }
            )
        )
    ));
    client
        .with_state(|state| {
            assert_eq!(
                state.proposal_nonce_high_water(hellas_kernel::Side::A),
                limit
            );
            assert!(state.job_book().pending_proposal().is_none());
            assert_eq!(state.jobs().count() as u64, limit);
            assert_eq!(
                state.ledger(hellas_kernel::Side::A).credited_cumulative(),
                0
            );
        })
        .await
        .unwrap();
    let content = client_content(&mut client).await;
    client.close().await.unwrap();
    content.close().await;
    drop(client);
    let reopened = fixture
        .store(hellas_channel::work_store::Role::Client)
        .await;
    assert_eq!(
        reopened
            .state()
            .proposal_nonce_high_water(hellas_kernel::Side::A),
        limit
    );
    assert_eq!(reopened.state().jobs().count() as u64, limit);
}

fn gateway(backend: crate::Backend) -> Arc<crate::ExecutorGateway> {
    crate::ExecutorGateway::new(
        [(
            "paid".into(),
            crate::BackendEntry {
                backend,
                evaluator: None,
                max_in_flight: std::num::NonZeroUsize::MIN,
            },
        )]
        .into(),
        Arc::new(ProducerSigningKey::from_secret_bytes([1; 32]).unwrap()),
        hellas_channel::test_support::context(),
    )
}

fn request(gateway: &crate::ExecutorGateway) -> hellas_gateway::WorkOutputStream<OutputEvent> {
    use hellas_gateway::WorkExecutionBackend as _;
    gateway
        .fetch(
            "paid",
            crate::test_support::request_job(&gateway.jobs),
            hellas_gateway::WorkFetchRequest {
                service: "openai".into(),
                method: "responses".into(),
                body: BODY.to_vec(),
            },
        )
        .unwrap()
}

/// Waits for the first proposal to be refused, or to be signed.
/// Returns the height at which its acceptance window ends.
async fn proposed(
    client: &ClientService,
    refused: bool,
    stream: &mut hellas_gateway::WorkOutputStream<OutputEvent>,
) -> u64 {
    loop {
        if let Some(deadline) = client
            .with_state(|s| {
                let job = s.jobs().next()?;
                let d = s.channel().deadlines(job.authorization()).unwrap();
                (job.phase() == JobPhase::HalfSigned
                    && s.job_book().pending_proposal().is_none() == refused)
                    .then_some(d.acceptance.get())
            })
            .await
            .unwrap()
        {
            return deadline;
        }
        tokio::select! {
            item = stream.next() => panic!("answered before a retry: {item:?}"),
            () = tokio::task::yield_now() => {}
        }
    }
}

#[tokio::test]
async fn a_late_provider_accepts_the_same_proposal_and_is_paid_once() {
    use hellas_gateway::{WorkEvent, WorkExecutionBackend as _};
    let (fixture, backend, endpoint, _validator) = cached_paid_backend().await;
    let provider = fixture.provider().await;
    let execution = super::recovery::Backend::default();
    let calls = execution.0.clone();
    let (server, dialer, serving) = serve_channel(
        &fixture,
        &endpoint,
        crate::paid_provider::MountedWork::with_backend(execution),
        &provider,
    )
    .await;
    let crate::BackendState::Paid(paid) = &backend.state else {
        unreachable!()
    };
    let (client, channel) = {
        let mut cached = paid.session.lock().unwrap();
        let session = Arc::get_mut(cached.as_mut().unwrap()).unwrap();
        session.dialer = dialer;
        (session.client.clone(), session.managed_channel().unwrap())
    };
    // With no block source mounted the provider cannot yet verify height two.
    fixture.advance_observer(&client.observer(), 2).await;
    let gateway = gateway(backend);
    let mut stream = request(&gateway);
    proposed(&client, true, &mut stream).await;
    // The client gets the whole answer before it is paid for.
    let unpaid = channel.payments.lock().await;
    fixture.advance_observer(&provider, 2).await;
    while !matches!(
        stream.next().await.unwrap().unwrap(),
        WorkEvent::Output(event) if event.terminal() == Some(true)
    ) {}
    drop(unpaid);
    gateway.drain().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    provider
        .with_state(|s| {
            assert_eq!(s.proposal_nonce_high_water(Side::A), 1);
            assert_eq!(s.ledger(Side::A).credited_cumulative(), PRICE);
        })
        .await
        .unwrap();
    server.close().await;
    assert!(serving.await.unwrap());
    endpoint.close().await;
}

#[tokio::test]
async fn a_provider_serving_another_channel_cannot_replace_the_funded_edge() {
    use crate::execution::ExecutionError;
    use hellas_gateway::{WorkExecutionBackend as _, WorkGatewayError};
    let (fixture, backend, endpoint, _validator) = cached_paid_backend().await;
    let other = PaidFixture::with_funding(fixture.config.network(), [21, 22]);
    let (server, dialer, serving) = serve_channel(
        &fixture,
        &endpoint,
        crate::paid_provider::MountedWork::default(),
        &other.provider().await,
    )
    .await;
    let crate::BackendState::Paid(paid) = &backend.state else {
        unreachable!()
    };
    let client = {
        let mut cached = paid.session.lock().unwrap();
        let session = Arc::get_mut(cached.as_mut().unwrap()).unwrap();
        session.dialer = dialer;
        session.client.clone()
    };
    let channels = paid.channels.clone();
    let gateway = gateway(backend);
    let mut stream = request(&gateway);
    let deadline = proposed(&client, false, &mut stream).await;
    fixture
        .advance_observer(&client.observer(), deadline + 1)
        .await;
    let error = stream.next().await.unwrap().unwrap_err();
    assert!(
        matches!(&error, WorkGatewayError::Execution(cause)
        if matches!(cause.downcast_ref::<ExecutionError>(),
            Some(ExecutionError::Paid(PaidClientError::Propose(
                ProposeError::Transport(status)
            ))) if status.code() == hellas_wire::WireCode::Unavailable)),
        "{error:?}"
    );
    assert!(stream.next().await.is_none());
    assert!(
        gateway.backends()[0].down,
        "the missing provider route is unavailable"
    );
    let admitting = channels.admitting().await.unwrap().unwrap();
    assert_eq!(
        admitting.descriptor.channel().id(),
        fixture.descriptor.channel().id()
    );
    gateway.drain().await.unwrap();
    server.close().await;
    assert!(serving.await.unwrap());
    endpoint.close().await;
}

#[tokio::test]
async fn a_channel_observer_stopped_by_its_store_refuses_work_with_the_reason() {
    use hellas_gateway::{WorkExecutionBackend as _, WorkGatewayError};
    let (_fixture, backend, endpoint, _validator) = cached_paid_backend().await;
    let crate::BackendState::Paid(paid) = &backend.state else {
        unreachable!()
    };
    let session = paid.session.lock().unwrap().take().unwrap();
    let channel = session.managed_channel().unwrap();
    // A panic under the endpoint lock poisons the channel, as a failed write does.
    let poisoned = session.client.clone();
    tokio::spawn(async move {
        poisoned
            .with_state(|_| panic!("channel write failed"))
            .await
    })
    .await
    .unwrap_err();
    let refusal = channel.stopped().await.to_string();
    assert!(refusal.contains("no longer observed"), "{refusal}");
    let gateway = gateway(backend);
    let status = &gateway.backends()[0];
    assert!(status.down);
    assert_eq!(status.error.as_deref(), Some(refusal.as_str()));
    let mut stream = request(&gateway);
    let error = stream.next().await.unwrap().unwrap_err();
    assert!(
        matches!(&error, WorkGatewayError::PreProposal(inner)
            if matches!(&**inner, WorkGatewayError::Execution(cause)
                if matches!(cause.downcast_ref::<crate::execution::ExecutionError>(),
                    Some(crate::execution::ExecutionError::Paid(PaidClientError::ChannelUnobserved { .. }))))),
        "{error:?}"
    );
    assert!(
        matches!(gateway.backends()[0].error.as_deref(), Some(reason) if reason == refusal),
        "the stopped channel keeps its place and its reason after a refused request"
    );
    gateway.drain().await.unwrap();
    endpoint.close().await;
}

async fn cached_paid_backend() -> (
    PaidFixture,
    crate::Backend,
    Endpoint,
    tokio::net::TcpListener,
) {
    let fixture = PaidFixture::new();
    let validator = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = fixture.config.clone();
    config.chain = config
        .chain
        .with_validators(vec![format!("ws://{}", validator.local_addr().unwrap())])
        .unwrap();
    let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[1; 32]))
        .await
        .unwrap();
    let mut client = fixture.client().await;
    let content = client_content(&mut client).await;
    let options = PaidWorkOptions {
        content,
        config,
        provider: crate::test_support::address(endpoint.id()),
        provider_addrs: vec![],
        apple_policy: Default::default(),
        assurance: Assurance::ProducerSigned,
        expected_price: PRICE,
        acceptance: Default::default(),
        timeout: None,
        context: std::sync::Arc::new(hellas_channel::test_support::context()),
    };
    let owner = Arc::new(
        crate::client_owner::ClientOwner::new(
            Arc::new(hellas_kernel::SoftPasskey::from_secret_scalar([0x11; 32]).unwrap()),
            crate::test_support::signer(1).party_key(),
            &options.config,
        )
        .unwrap(),
    );
    let backend = crate::Backend::paid(
        Some(fixture.policy.invocation_policy.clone()),
        options.clone(),
        endpoint.clone(),
        crate::test_support::signer(1),
        owner,
    );
    let crate::BackendState::Paid(paid) = &backend.state else {
        unreachable!()
    };
    use hellas_channel::model::offer::{PaidOffer, SignedPaidOffer};
    let signed = SignedPaidOffer::sign(
        PaidOffer {
            provider: crate::test_support::enrollment(endpoint.id()).0,
            proposal: fixture.proposal.clone(),
            policy: fixture.policy.clone(),
        },
        &crate::test_support::signer(2),
    )
    .unwrap();
    let channel = paid.channels.start(
        &hellas_channel::test_support::context(),
        ChannelState::Funded(client.clone(), true),
        fixture.descriptor.clone(),
        signed,
        &paid.options.config,
        &crate::test_support::signer(1),
        None,
    );
    *paid.session.lock().unwrap() = Some(Arc::new(PaidWorkSession {
        provider_assurance: Assurance::ProducerSigned,
        setup_id: fixture.proposal.setup_id(),
        dialer: paid.dialer.clone(),
        args: options,
        descriptor: fixture.descriptor.clone(),
        policy: fixture.policy.clone(),
        client,
        observer: Some(SessionObserver::Daemon(channel)),
    }));
    (fixture, backend, endpoint, validator)
}
