use super::concurrency::{client_content, funded_session, work_options, work_server};
use super::*;
use crate::test_support::{BODY, PRICE, PaidFixture, signer};
use hellas_channel::work::{
    BackendFault, JobProposal, WorkBackend, WorkService, run_accepted_work,
};
use hellas_rpc::fetch::encode_fetch_event_payload;
use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent, OutputEvent};
use hellas_rpc::services::work::WorkServer;
use hellas_wire::Dispatcher;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

const RESPONSE: &str = "sdk-private-response";

pub(super) struct Backend(pub(super) Arc<AtomicUsize>, Arc<tokio::sync::Semaphore>);
impl Default for Backend {
    fn default() -> Self {
        Self(
            Arc::new(AtomicUsize::new(0)),
            Arc::new(tokio::sync::Semaphore::new(2)),
        )
    }
}

impl WorkBackend for Backend {
    fn try_admit(
        &self,
        backend: &hellas_channel::work::admission::BackendKey,
        _caller: hellas_auth::PublicKey,
    ) -> Result<hellas_channel::work::admission::WorkPermit, BackendFault> {
        let domain = backend.domain();
        Ok(hellas_channel::work::admission::WorkPermit::new(
            domain,
            self.1.clone().try_acquire_owned().map_err(|_| {
                BackendFault::from(hellas_channel::work::admission::AdmissionError::Capacity)
            })?,
        ))
    }
    async fn execute(
        &self,
        input: hellas_channel::work::Admitted,
    ) -> Result<Vec<hellas_rpc::OutputEventEnvelope>, hellas_channel::work::BackendFault> {
        self.0.fetch_add(1, Ordering::SeqCst);
        http_reply(self, input, 200, vec![], RESPONSE).await
    }
}

pub(super) async fn http_reply(
    backend: &impl WorkBackend,
    input: hellas_channel::work::Admitted,
    status: u16,
    headers: Vec<(String, String)>,
    body: &str,
) -> Result<Vec<hellas_rpc::OutputEventEnvelope>, BackendFault> {
    let domain = hellas_channel::work::admission::BackendKey::of(input.invocation())?;
    let caller = input.invocation().request.runner_public_key;
    let (prepared, _, _, admission) = input
        .reserve(async { backend.try_admit(&domain, caller) })
        .await?
        .into_parts_and_admission();
    let _running = admission
        .dispatch(hellas_channel::test_support::current())
        .await?;
    let key = ProducerSigningKey::from_secret_bytes([2; 32]).unwrap();
    use base64::Engine as _;
    let http = |event| {
        encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(event))).unwrap()
    };
    Ok(hellas_rpc::protocol::invocation::fetch::output(
        &[
            http(HttpResponseEvent::Head {
                dropped_non_ascii: false,
                status,
                headers,
            }),
            http(HttpResponseEvent::Body {
                base64: base64::engine::general_purpose::STANDARD.encode(body),
            }),
        ],
        &hellas_rpc::fetch::encode_http_terminal(hellas_rpc::output::HttpFraming::Length).unwrap(),
    )
    .unwrap()
    .sign(&prepared.request, &key, 65536)
    .unwrap())
}

fn assert_no_payloads(root: &std::path::Path) {
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_no_payloads(&path);
        } else {
            let bytes = std::fs::read(&path).unwrap();
            use base64::Engine as _;
            let encoded = base64::engine::general_purpose::STANDARD.encode(RESPONSE);
            for payload in [BODY, RESPONSE.as_bytes(), encoded.as_bytes()] {
                assert!(
                    !bytes.windows(payload.len()).any(|window| window == payload),
                    "payload in {}",
                    path.display()
                );
            }
        }
    }
}

pub(super) async fn accept(
    fixture: &PaidFixture,
    provider: &WorkService,
    client: &mut ClientService,
) -> (hellas_auth::Digest, JobProposal) {
    let proposal = fixture.proposal();
    let request = client
        .propose(
            &proposal,
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
        .unwrap();
    let response = crate::test_support::accept_uploaded(fixture, provider, client, &request).await;
    let work = client
        .client()
        .await
        .unwrap()
        .accepted(&response)
        .await
        .unwrap();
    (work, proposal)
}

pub(super) async fn deliver(
    provider: &WorkService,
    client: &mut ClientService,
    backend: &impl WorkBackend,
    work: hellas_auth::Digest,
) {
    let ready = provider.readiness().await.unwrap();
    run_accepted_work(provider, &ready, backend, work, None)
        .await
        .unwrap();
    let context = hellas_wire::TransportContext {
        open_exporter: Some([8; 32]),
        ..Default::default()
    };
    let (transport, server) =
        hellas_channel::test_support::transport::transport_pair_without_write_authority(
            context.clone(),
            context,
        );
    let serving = hellas_channel::test_support::channel::serve_work(server, provider.clone());
    hellas_channel::work::fetch_result_stream(transport, client, &ready, work, |_| Ok(()))
        .await
        .unwrap();
    serving.abort();
}

pub(super) async fn recover_client(
    fixture: &PaidFixture,
    provider: &WorkService,
    store: hellas_channel::work_store::ChannelStore,
    height: u64,
) -> (ClientService, hellas_store::content::DiskStore) {
    let content = store.content_store();
    let client = ClientService::new(
        hellas_channel::test_support::context(),
        PaidEndpoint::recover(store, signer(1)).unwrap(),
    );
    fixture.advance_observer(&client.observer(), height).await;
    fixture.advance_observer(provider, height).await;
    (client, content)
}

pub(super) async fn credited(provider: &WorkService) -> u64 {
    provider
        .with_state(|state| state.ledger(Side::A).credited_cumulative())
        .await
        .unwrap()
}

pub(super) fn session(
    fixture: &PaidFixture,
    server: &Endpoint,
    dialer: Arc<ProviderDialer>,
    client: ClientService,
    content: hellas_store::content::DiskStore,
) -> PaidWorkSession {
    let timeout = Some(Duration::from_secs(5));
    let args = work_options(
        fixture,
        server.id(),
        server.bound_sockets(),
        content,
        timeout,
    );
    funded_session(fixture, args, dialer, client)
}

pub(super) async fn shutdown(mut session: PaidWorkSession, endpoint: Endpoint) {
    session.shutdown().await;
    session.args.content.close().await;
    drop(session);
    endpoint.close().await;
}

#[tokio::test]
async fn restart_pays_delivered_fetch_once_and_skips_lost_payload_jobs() {
    async {
        let fixture = PaidFixture::new();
        let (mut client, provider) = fixture.services().await;
        let (lost, _) = accept(&fixture, &provider, &mut client).await;
        let (delivered, delivered_proposal) = accept(&fixture, &provider, &mut client).await;
        assert_ne!(lost, delivered);
        let backend = Backend::default();
        deliver(&provider, &mut client, &backend, delivered).await;
        client
            .client()
            .await
            .unwrap()
            .verified(delivered, &delivered_proposal.prepared_input)
            .await
            .unwrap();
        // Crash after verified delivery, before creating any payment certificate.
        assert!(
            client
                .client()
                .await
                .unwrap()
                .state()
                .last_payment(hellas_kernel::Side::A)
                .is_none()
        );
        assert_no_payloads(fixture.root.path());
        client_content(&mut client).await.close().await;
        drop(client);

        let server = work_server().await;
        let (bundle, key) = enrollment(server.id());
        let trust = hellas_client::ProviderTrustAnchor::new(
            bundle.content_id(),
            Assurance::ProducerSigned,
            Default::default(),
            crate::identity::assertion_counters(fixture.root.path()),
        );
        let rpc_calls = Arc::new(AtomicUsize::new(0));
        let serving = tokio::spawn({
            let rpc_calls = rpc_calls.clone();
            let server = server.clone();
            let provider = provider.clone();
            async move {
                let mut tasks = tokio::task::JoinSet::new();
                while let Some(incoming) = server.accept().await {
                    let bundle = bundle.clone();
                    let key = key.clone();
                    let provider = provider.clone();
                    let rpc_calls = rpc_calls.clone();
                    tasks.spawn(async move {
                        let transport = IrohTransport::new(incoming.await.unwrap());
                        serve_open::<hellas_rpc::services::work::Open>(&transport, bundle, key)
                            .await;
                        let handler = WorkServer(provider);
                        while let Ok(Some(inbound)) = transport.accept().await {
                            rpc_calls.fetch_add(1, Ordering::SeqCst);
                            Dispatcher::<IrohTransport>::dispatch(&handler, inbound)
                                .await
                                .unwrap();
                        }
                    });
                }
                while let Some(result) = tasks.join_next().await {
                    result.unwrap();
                }
            }
        });
        for restart in 0..2 {
            let store = fixture.store(Role::Client).await;
            assert!(store.state().job_by_id(lost).is_some());
            assert_eq!(
                store.state().last_payment(hellas_kernel::Side::A).is_some(),
                restart == 1
            );
            for job in store.state().jobs() {
                assert!(job.prepared_input().is_empty());
                assert!(job.transcript().is_empty());
                assert_eq!(job.result().is_some(), job.work_id() == delivered);
            }
            if restart == 0 {
                assert!(
                    store
                        .state()
                        .job_by_id(delivered)
                        .unwrap()
                        .result()
                        .is_some()
                );
            }
            let (client, content) = recover_client(&fixture, &provider, store, 2 + restart).await;
            let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[5; 32]))
                .await
                .unwrap();
            let dialer = Arc::new(ProviderDialer::new(
                server.id(),
                server.bound_sockets(),
                endpoint.clone(),
                trust.clone(),
                Arc::new(hellas_channel::test_support::context()),
            ));
            let mut session = session(&fixture, &server, dialer, client, content);
            session.needs_recovery = true;
            session.recover_retained().await.unwrap();
            assert!(!session.needs_recovery);
            assert_eq!(credited(&provider).await, PRICE);
            if restart == 1 {
                use hellas_channel::work_close::CloseChannel as _;
                let worker = session.client.worker();
                let mut driver = worker.drive().unwrap();
                let mut journal = driver.store().await.unwrap();
                let height = journal.state().cursor().0;
                journal
                    .commit(
                        hellas_channel::work_store::ChannelRecord::CloseIntent {
                            validity: hellas_kernel::Validity {
                                from: height,
                                through: height + 1,
                            },
                        },
                        &hellas_kernel::Secp256k1Verifier::new(),
                    )
                    .await
                    .unwrap();
                drop(journal);
                drop(driver);
                session.needs_recovery = true;
                let before = rpc_calls.load(Ordering::SeqCst);
                session.recover_retained().await.unwrap();
                assert_eq!(rpc_calls.load(Ordering::SeqCst), before);
            }
            assert_no_payloads(fixture.root.path());
            shutdown(session, endpoint).await;
        }
        assert_eq!(backend.0.load(Ordering::SeqCst), 1);
        server.close().await;
        serving.await.unwrap();
    }
    .await;
}
