use super::*;
use crate::node::{PaidTarget, Target, paid::ResidentPaid};
use crate::test_support::{BODY, PRICE, PaidFixture};
use hellas_channel::work::{Admitted, BackendFault, WorkBackend, admission::WorkPermit};
use hellas_channel::work_close::CloseChannel as _;
use hellas_rpc::output::OutputEvent;
use hellas_rpc::services::work::Work;
use tokio::sync::{Mutex, Semaphore, mpsc};

pub(super) async fn client_content(client: &mut ClientService) -> hellas_store::content::DiskStore {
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

pub(super) async fn work_server() -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .alpns(vec![Work::ALPN.as_bytes().to_vec()])
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap()
}

pub(crate) async fn serve_channel(
    fixture: &PaidFixture,
    endpoint: &Endpoint,
    mount: crate::paid_provider::MountedWork,
    provider: &hellas_channel::work::WorkService,
) -> (Endpoint, Arc<ProviderDialer>, tokio::task::JoinHandle<bool>) {
    let server = work_server().await;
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
            let mut accepted = false;
            let mut conns = tokio::task::JoinSet::new();
            while let Some(inc) = server.accept().await {
                accepted = true;
                let (m, b, p) = (mount.clone(), bundle.clone(), producer.clone());
                conns.spawn(async move {
                    let Ok(conn) = inc.await else { return };
                    let tr = IrohTransport::new(conn);
                    let proof = crate::test_identity::OpenProof(b, p);
                    let Ok(h) = m.accept_iroh(&tr, proof).await else {
                        return;
                    };
                    let (h, mut calls) = (Arc::new(h), tokio::task::JoinSet::new());
                    while let Ok(Some(inb)) = tr.accept().await {
                        let h = h.clone();
                        calls.spawn(async move {
                            let _ =
                                hellas_wire::Dispatcher::<IrohTransport>::dispatch(&*h, inb).await;
                        });
                    }
                    calls.join_all().await;
                });
            }
            conns.join_all().await;
            accepted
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

fn controlled_backend() -> (
    crate::paid_provider::MountedWork,
    mpsc::UnboundedReceiver<usize>,
    [Arc<Semaphore>; 3],
) {
    let (started, starts) = mpsc::unbounded_channel();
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
    (mount, starts, gates)
}

pub(super) fn fetch_job() -> crate::job::Job {
    crate::job::Job::fetch(
        hellas_rpc::fetch::FetchTarget::Generic,
        PRICE,
        hellas_rpc::FetchContract::http().unwrap(),
        "openai".into(),
        "responses".into(),
        BODY.to_vec(),
        Assurance::ProducerSigned,
    )
    .unwrap()
}

async fn paid_concurrency(cancel: bool) {
    async {
        let fixture = PaidFixture::new();
        let (mut client, provider) = fixture.services().await;
        let (mount, mut starts, gates) = controlled_backend();
        let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[1; 32]))
            .await
            .unwrap();
        let (server, dialer, serving) = serve_channel(&fixture, &endpoint, mount, &provider).await;
        let content = client_content(&mut client).await;
        let args = work_options(&fixture, server.id(), server.bound_sockets(), content, None);
        let session = Arc::new(Mutex::new(funded_session(&fixture, args, dialer, client)));
        let job = fetch_job();
        let key = ProducerSigningKey::from_secret_bytes([1; 32]).unwrap();
        let jobs = crate::test_support::jobs();
        let mut request_jobs = Vec::new();
        let mut tasks = Vec::new();
        let mut streams = Vec::new();
        for index in 0..2 {
            let proposed = Arc::new(AtomicBool::new(false));
            let delivery = session
                .lock()
                .await
                .propose_job(&job, &key, &proposed, None)
                .await
                .unwrap();
            assert!(proposed.load(Ordering::Acquire));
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
        let delivery = session
            .lock()
            .await
            .propose_job(&job, &key, &Arc::new(AtomicBool::new(false)), None)
            .await
            .unwrap();
        assert_eq!(starts.recv().await.unwrap(), 2);
        gates[2].add_permits(1);
        assert!(matches!(
            delivery.collect(None, None, None, None).await,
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
        let proposed = Arc::new(AtomicBool::new(false));
        client
            .propose(&fixture.proposal(), &content, Some(proposed.clone()))
            .await
            .unwrap();
        assert!(proposed.load(Ordering::Acquire));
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
    let proposed = Arc::new(AtomicBool::new(false));
    let error = client
        .propose(&fixture.proposal(), &content, Some(proposed.clone()))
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
    assert!(!proposed.load(Ordering::Acquire));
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

#[tokio::test]
async fn gateway_waits_for_settlement_before_replacing_a_paid_channel() {
    use hellas_channel::model::setup::Settlement;
    use hellas_channel::test_support::channel::contest_at;
    use hellas_gateway::{WorkExecutionBackend as _, WorkGatewayError};
    for (at_horizon, provider_close) in [(false, false), (true, false), (false, true)] {
        let (fixture, target, endpoint, validator) = cached_paid_backend().await;
        let paid = target.resident().unwrap().clone();
        let cached = paid.published_slot().await.unwrap().session.clone();
        let observer = cached.lock().await.as_ref().unwrap().client.observer();
        let edge = fixture.descriptor.channel().edge();
        let height = if provider_close {
            2
        } else if at_horizon {
            fixture.descriptor.admission_horizon().get()
        } else {
            let terms = fixture.descriptor.channel().payment_terms();
            terms.horizon.get()
                - terms.timing.admission
                - terms.timing.dispatch
                - terms.timing.delivery
                - terms.timing.grace
        };
        let contest = provider_close.then(|| hellas_kernel::ChannelRecord {
            kind: hellas_kernel::StartKind::By(Side::B),
            spoke: [false, true],
            exit: [false, true],
            ..contest_at(edge, height)
        });
        let read = fixture.observed(height, contest.as_ref());
        observer.drive().unwrap().observe(&read).await.unwrap();
        observer.observe_unavailable(height).await.unwrap();
        let gateway = gateway(target);
        for _ in 0..2 {
            let mut stream = request(&gateway);
            let error = stream.next().await.unwrap().unwrap_err();
            assert!(
                matches!(error, WorkGatewayError::PreProposal(_)),
                "{error:?}"
            );
            assert!(stream.next().await.is_none());
            assert!(gateway.backends()[0].down);
            assert!(
                cached.lock().await.is_some(),
                "the funded channel must keep observing its close"
            );
        }
        let mut read = fixture.observed(height + 1, None);
        read.payment = None;
        observer.observe_absence(edge, &read).await.unwrap();
        read.settlement = Some(&Settlement::Unverifiable);
        observer.drive().unwrap().observe(&read).await.unwrap();
        drop(observer);
        let mut stream = request(&gateway);
        tokio::select! {
            result = stream.next() => panic!("settled channel still used for admission: {result:?}"),
            result = validator.accept() => { drop(result.unwrap()); },
        }
        drop(stream);
        gateway.drain().await.unwrap();
        endpoint.close().await;
    }
}

fn gateway(target: PaidTarget) -> Arc<crate::ExecutorGateway> {
    crate::ExecutorGateway::new(
        [(
            "paid".into(),
            crate::BackendEntry {
                target: Ok(Target::Paid(target)),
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

#[tokio::test]
async fn a_provider_serving_another_channel_cannot_replace_the_funded_edge() {
    use crate::execution::ExecutionError;
    use crate::transact::TransactError;
    use hellas_channel::work::{ProposeError, WorkRefusal};
    use hellas_gateway::{WorkExecutionBackend as _, WorkGatewayError};
    let (fixture, target, endpoint, _validator) = cached_paid_backend().await;
    let other = PaidFixture::with_funding(fixture.config.network(), [21, 22]);
    let (server, dialer, serving) = serve_channel(
        &fixture,
        &endpoint,
        crate::paid_provider::MountedWork::default(),
        &other.provider().await,
    )
    .await;
    let paid = target.resident().unwrap().clone();
    let cached = paid.published_slot().await.unwrap().session.clone();
    cached.lock().await.as_mut().unwrap().dialer = dialer;
    let gateway = gateway(target);
    for _ in 0..2 {
        let mut stream = request(&gateway);
        let error = stream.next().await.unwrap().unwrap_err();
        assert!(
            matches!(&error, WorkGatewayError::Execution(cause)
            if matches!(cause.downcast_ref::<ExecutionError>(),
                Some(ExecutionError::Transaction(TransactError::Client(PaidClientError::Propose(
                    ProposeError::Refused { refusal: WorkRefusal::NotReady, .. }
                )))))),
            "{error:?}"
        );
        assert!(stream.next().await.is_none());
        assert!(
            gateway.backends()[0].down,
            "the missing provider route is unavailable"
        );
        let held = cached.lock().await;
        assert_eq!(
            held.as_ref().unwrap().descriptor().channel().id(),
            fixture.descriptor.channel().id()
        );
    }
    gateway.drain().await.unwrap();
    server.close().await;
    assert!(serving.await.unwrap());
    endpoint.close().await;
}

#[tokio::test]
async fn a_channel_observer_stopped_by_its_journal_refuses_work_with_the_reason() {
    use hellas_gateway::{WorkExecutionBackend as _, WorkGatewayError};
    let (fixture, target, endpoint, _validator) = cached_paid_backend().await;
    let paid = target.resident().unwrap().clone();
    let slot = paid.slot.lock().await.take().unwrap();
    let client = slot.session.lock().await.take().unwrap().client.clone();
    // A panic under the endpoint lock poisons the journal, as a failed write does.
    let poisoned = client.clone();
    tokio::spawn(async move {
        poisoned
            .with_state(|_| panic!("journal write failed"))
            .await
    })
    .await
    .unwrap_err();
    let channel = paid.channels.start(
        &hellas_channel::test_support::context(),
        ChannelState::Funded(client, PaidChannelAdmission::Open, true),
        fixture.descriptor.clone(),
        signed_offer(&fixture, endpoint.id()),
        &paid.options.config,
        &crate::test_support::signer(1),
        None,
    );
    let refusal = channel.stopped().await.to_string();
    assert!(refusal.contains("no longer observed"), "{refusal}");
    let gateway = gateway(target);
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

pub(crate) async fn cached_paid_backend()
-> (PaidFixture, PaidTarget, Endpoint, tokio::net::TcpListener) {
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
        config,
        ..work_options(&fixture, endpoint.id(), vec![], content, None)
    };
    let owner = Arc::new(
        crate::client_owner::ClientOwner::new(
            Arc::new(hellas_kernel::SoftPasskey::from_secret_scalar([0x11; 32]).unwrap()),
            crate::test_support::signer(1).party_key(),
            &options.config.chain,
        )
        .unwrap(),
    );
    let Target::Paid(target) = Target::resident_from_parts(
        Some(fixture.policy.invocation_policy.clone()),
        options.clone(),
        endpoint.clone(),
        crate::test_support::signer(1),
        owner,
    ) else {
        unreachable!()
    };
    let paid = target.resident().unwrap().clone();
    let dl = Arc::new(ProviderDialer::new(
        endpoint.id(),
        vec![],
        endpoint.clone(),
        options.trust(),
        std::sync::Arc::new(hellas_channel::test_support::context()),
    ));
    let session = funded_session(&fixture, options, dl, client);
    paid.install_session_for_test(session, 0).await;
    (fixture, target, endpoint, validator)
}

pub(crate) fn signed_offer(
    f: &PaidFixture,
    node: iroh::EndpointId,
) -> hellas_channel::model::offer::SignedPaidOffer {
    use hellas_channel::model::offer::{PaidOffer, SignedPaidOffer};
    let offer = PaidOffer {
        provider: crate::test_support::enrollment(node).0,
        proposal: f.proposal.clone(),
        policy: f.policy.clone(),
        addresses: vec![],
    };
    SignedPaidOffer::sign(offer, &crate::test_support::signer(2)).unwrap()
}

pub(crate) async fn settle_local(f: &PaidFixture, client: &ClientService) -> u64 {
    let h = f.descriptor.admission_horizon().get() + 1;
    let obs = client.observer();
    let mut r = f.observed(h, None);
    r.payment = None;
    obs.observe_absence(f.descriptor.channel().edge(), &r)
        .await
        .unwrap();
    r.settlement = Some(&hellas_channel::model::setup::Settlement::Unverifiable);
    obs.drive().unwrap().observe(&r).await.unwrap();
    h
}

pub(super) fn work_options(
    f: &PaidFixture,
    node: iroh::EndpointId,
    provider_addrs: Vec<SocketAddr>,
    content: hellas_store::content::DiskStore,
    timeout: Option<Duration>,
) -> PaidWorkOptions {
    PaidWorkOptions {
        content,
        config: f.config.clone(),
        provider: crate::test_support::address(node),
        provider_addrs,
        apple_policy: Default::default(),
        assurance: Assurance::ProducerSigned,
        expected_price: PRICE,
        acceptance: Default::default(),
        timeout,
        context: Arc::new(hellas_channel::test_support::context()),
    }
}

/// An unobserved session that needs no recovery.
pub(super) fn funded_session(
    f: &PaidFixture,
    args: PaidWorkOptions,
    dialer: Arc<ProviderDialer>,
    client: ClientService,
) -> PaidWorkSession {
    PaidWorkSession {
        provider_assurance: Assurance::ProducerSigned,
        setup_id: f.proposal.setup_id(),
        args,
        descriptor: f.descriptor.clone(),
        policy: f.policy.clone(),
        dialer,
        client,
        observer: None,
        needs_recovery: false,
    }
}

pub(crate) async fn observed_controlled_paid_backend() -> (
    PaidFixture,
    PaidTarget,
    Arc<ObservedChannel>,
    Endpoint,
    Endpoint,
    tokio::task::JoinHandle<bool>,
    mpsc::UnboundedReceiver<usize>,
    [Arc<Semaphore>; 3],
    hellas_channel::work::WorkService,
) {
    let pk = hellas_kernel::SoftPasskey::from_secret_scalar([0x11; 32]).unwrap();
    let net = hellas_kernel::NetworkId::new("sdk-paid-test").unwrap();
    let f = PaidFixture::with_client_owner(net, [11, 12], Some(pk.party_key()));
    let (mut client, provider) = f.services().await;
    let (mount, starts, gates) = controlled_backend();
    let key = SecretKey::from_bytes(&[1; 32]);
    let ep = bind_paid_endpoint(key).await.unwrap();
    let (srv, dialer, serving) = serve_channel(&f, &ep, mount, &provider).await;
    let content = client_content(&mut client).await;
    let opts = work_options(&f, srv.id(), srv.bound_sockets(), content, None);
    let obs = ObservedChannel::detached_for_test(signed_offer(&f, srv.id()), f.descriptor.clone());
    let sk = crate::test_support::signer(1);
    let ow =
        crate::client_owner::ClientOwner::new(Arc::new(pk), sk.party_key(), &opts.config.chain)
            .unwrap();
    let pol = Some(f.policy.invocation_policy.clone());
    let Target::Paid(target) =
        Target::resident_from_parts(pol, opts.clone(), ep.clone(), sk, Arc::new(ow))
    else {
        unreachable!()
    };
    let paid = target.resident().unwrap().clone();
    let mut session = funded_session(&f, opts, dialer, client);
    session.observer = Some(obs.clone());
    paid.install_session_for_test(session, 0).await;
    (f, target, obs, ep, srv, serving, starts, gates, provider)
}

pub(crate) async fn rotate_paid_generation_for_test(
    old: &PaidFixture,
    paid: &ResidentPaid,
    ep: &Endpoint,
) -> SetupId {
    use PaidChannelAdmission::Settled;
    let ctx = hellas_channel::test_support::context();
    let sk = crate::test_support::signer(1);
    let slot = paid.published_slot().await.unwrap();
    let old_c = slot.session.lock().await.as_ref().unwrap().client.clone();
    settle_local(old, &old_c).await;
    let st = ChannelState::Funded(old_c, Settled, false);
    let d = old.descriptor.clone();
    let o = signed_offer(old, ep.id());
    let ch = &paid.channels;
    let obs = ch.start(&ctx, st, d, o, &paid.options.config, &sk, None);
    obs.stopped().await;
    let next = PaidFixture::with_funding(old.config.network(), [31, 32]);
    let mut c = next.client().await;
    let mut opts = paid.options.clone();
    opts.content = client_content(&mut c).await;
    let (id, e, t) = (ep.id(), ep.clone(), opts.trust());
    let dl = Arc::new(ProviderDialer::new(id, vec![], e, t, Arc::new(ctx)));
    let session = funded_session(&next, opts, dl, c);
    paid.install_session_for_test(session, ch.generation())
        .await;
    next.proposal.setup_id()
}

#[tokio::test]
async fn a6_a7_a8_observer_permits_settled_floor_and_standalone_reconnect() {
    use crate::paid_client::offer::RetainedSetups;
    use hellas_auth::{PublicKey, authority::PrincipalId};
    use hellas_chain::proof_verify::ProofVerifier as Pv;
    use hellas_channel::work_store::ChannelStore;
    use std::sync::atomic::AtomicUsize;
    use tokio::{net::TcpListener, sync::Notify};
    use tokio_tungstenite::accept_async;
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l9 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a1, a9) = (l1.local_addr().unwrap(), l9.local_addr().unwrap());
    let c1 = Arc::new(AtomicUsize::new(0));
    let c1_bg = c1.clone();
    let s1 = tokio::spawn(async move {
        let mut keep = Vec::new();
        while let Ok((s, _)) = l1.accept().await {
            if let Ok(w) = accept_async(s).await {
                c1_bg.fetch_add(1, Ordering::AcqRel);
                keep.push(w);
            }
        }
    });
    let got9 = Arc::new(Notify::new());
    let g9 = got9.clone();
    let s9 = tokio::spawn(async move {
        let mut w = accept_async(l9.accept().await.unwrap().0).await.unwrap();
        if w.next().await.is_some() {
            g9.notify_one();
        }
        std::future::pending::<()>().await;
    });
    let f = PaidFixture::new();
    let ctx = hellas_channel::test_support::context();
    let sk = crate::test_support::signer(1);
    let v = Arc::new(Pv::for_profile(&f.config.chain).unwrap());
    let r0 = RemoteLightClient::connect(format!("ws://{a1}"), v.clone())
        .await
        .unwrap();
    let t0 = ctx.current();
    assert!(!observers::check_mounted_floor(&ctx, t0 + Duration::from_millis(80), 10, &r0).await);
    assert!(ctx.current().duration_since(t0).unwrap_or_default() < Duration::from_secs(2));

    let base = c1.load(Ordering::Acquire);
    let payer = PayerChannels::default();
    let mut cfg = f.config.clone();
    let u1 = vec![format!("ws://{a1}")];
    cfg.chain = cfg.chain.with_validators(u1).unwrap();
    let go = |ch: &Arc<ProviderChannels>, fi: &PaidFixture, c, n, cf, r| {
        let st = ChannelState::Funded(c, PaidChannelAdmission::Open, false);
        let (d, o) = (fi.descriptor.clone(), signed_offer(fi, n));
        ch.start(&ctx, st, d, o, cf, &sk, r)
    };
    for i in 0u8..8 {
        let fi = PaidFixture::with_funding(f.config.network(), [40 + i, 50 + i]);
        let n = SecretKey::from_bytes(&[60 + i; 32]).public();
        let (ch, c) = (payer.provider(&cfg, n), fi.client().await);
        let _ = go(&ch, &fi, c, n, &cfg, None);
    }
    let dl = ctx.current() + Duration::from_secs(3);
    while c1.load(Ordering::Acquire) < base + 8 {
        assert!(ctx.current() < dl);
        ctx.sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(payer.available_permits(), 8);
    let held = payer.acquire_permits_for_test(7).await;
    let before = payer.permits_acquired();
    let n9 = SecretKey::from_bytes(&[99; 32]).public();
    let r9 = RemoteLightClient::connect(format!("ws://{a9}"), v.clone())
        .await
        .unwrap();
    let (ch9, c9) = (payer.provider(&cfg, n9), f.client().await);
    let _c9 = go(&ch9, &f, c9, n9, &cfg, Some(r9));
    tokio::select! { () = got9.notified() => {} () = ctx.sleep(Duration::from_secs(2)) => panic!("9th") }
    assert!(payer.permits_acquired() > before);
    drop(held);
    payer.shutdown().await;
    s9.abort();
    s1.abort();

    // A8: closed watch stays pending and a standalone paid target reconnects on disconnect.
    let (tx, rx) = tokio::sync::watch::channel(f.config.chain.clone());
    drop(tx);
    let mut closed = Some(rx);
    assert!(futures::poll!(Box::pin(super::route_changed(&mut closed)).as_mut()).is_pending());
    assert!(closed.is_none());
    let (_, target, ep, lv) = cached_paid_backend().await;
    let reconn = Arc::new(Notify::new());
    let rc = reconn.clone();
    let sv = tokio::spawn(async move {
        let (mut keep, mut n) = (Vec::new(), 0usize);
        while let Ok((s, _)) = lv.accept().await {
            if let Ok(w) = accept_async(s).await {
                n += 1;
                if n > 1 {
                    rc.notify_one();
                    keep.push(w);
                }
            }
        }
    });
    let paid = target.resident().unwrap().clone();
    let opts = paid.options.clone();
    let (oc, ot) = (&opts.config, &opts.content);
    let u = oc.chain.validators()[0].clone();
    let rs = RemoteLightClient::connect(u, v).await.unwrap();
    let fs = PaidFixture::with_funding(oc.network(), [71, 72]);
    let cf = fs.client().await;
    let _o = go(&paid.channels, &fs, cf, ep.id(), oc, Some(rs));
    tokio::select! { () = reconn.notified() => {} () = ctx.sleep(Duration::from_secs(3)) => panic!("reconn") }
    paid.channels.shutdown().await;
    sv.abort();

    // A7: replacement preserves settled floor on immediate replace and restart.
    let root = opts.journal_root();
    root.durability().create_dir_all(&root).unwrap();
    let pk = hellas_kernel::SoftPasskey::from_secret_scalar([0x11; 32]).unwrap();
    let sub = PrincipalId::from_public_key(PublicKey::P256(pk.party_key().to_bytes())).unwrap();
    let f = PaidFixture::with_client_owner(oc.network(), [11, 12], Some(pk.party_key()));
    let empty = RetainedSetups::lookup(&opts, sub, sk.party_key())
        .await
        .unwrap();
    let orig = f.write_completed_client_setup(&root, ep.id()).await;
    let signed = signed_offer(&f, ep.id());
    crate::client_owner::seed_fixture_duty(&oc.chain, sub, sk.party_key(), &signed)
        .await
        .unwrap();
    let (ch, v) = (f.descriptor.channel().clone(), Secp256k1Verifier::new());
    let j = ChannelStore::open_fixture(&root, ch, Side::A, orig, ot.clone(), &v)
        .await
        .unwrap();
    let ep_r = PaidEndpoint::recover(j, sk.clone()).unwrap();
    let mut svc = ClientService::new(hellas_channel::test_support::context(), ep_r);
    let floor = settle_local(&f, &svc).await;
    svc.close().await.unwrap();
    let r = RetainedSetups::lookup(&opts, sub, sk.party_key())
        .await
        .unwrap();
    assert_eq!((r.floor(), r.settled_floor()), (None, floor));
    assert_eq!(super::open_floor(&r, None), (None, floor));
    let restored = PayerChannels::default();
    let mut books = Vec::new();
    super::recover_books(&root, oc.network(), ot, Some(&mut books))
        .await
        .unwrap();
    let rr = restored.restore(&ctx, books, oc, ot, sub, &sk).await;
    rr.unwrap();
    let pc = restored.provider(oc, ep.id());
    assert_eq!((pc.floor(), empty.floor()), (floor, None));
    assert_eq!(super::open_floor(&empty, Some(&pc)), (None, floor));
    restored.shutdown().await;
    ep.close().await;
}
