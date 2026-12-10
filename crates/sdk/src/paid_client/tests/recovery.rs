use super::*;
use crate::test_support::{BODY, PRICE, PaidFixture, signer};
use hellas_channel::work::{BackendFault, WorkBackend, run_accepted_work};
use hellas_channel::work_close::CloseChannel as _;
use hellas_rpc::fetch::{encode_fetch_event_payload, encode_fetch_terminal_payload};
use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent, OutputEvent, StopReason};
use hellas_rpc::services::work::{Work, WorkServer};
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
        let backend = hellas_channel::work::admission::BackendKey::of(input.invocation())?;
        let caller = input.invocation().request.runner_public_key;
        let (prepared, _, _, admission) = input
            .reserve(async { self.try_admit(&backend, caller) })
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
                    status: 200,
                    headers: vec![],
                }),
                http(HttpResponseEvent::Body {
                    base64: base64::engine::general_purpose::STANDARD.encode(RESPONSE),
                }),
            ],
            &encode_fetch_terminal_payload(&OutputEvent::Finished {
                stop_reason: StopReason::EndOfText,
                usage: None,
            })
            .unwrap(),
        )
        .unwrap()
        .sign(&prepared.request, &key, 65536)
        .unwrap())
    }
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

async fn accept_uploaded_fetch(
    fixture: &PaidFixture,
    provider: &hellas_channel::work::WorkService,
    client: &hellas_channel::work::ClientService,
    request: &hellas_rpc::pb::work::AcceptWorkRequest,
) -> hellas_rpc::pb::work::AcceptWorkResponse {
    crate::test_support::accept_uploaded(fixture, provider, client, request).await
}

#[tokio::test]
async fn restart_pays_delivered_fetch_once_and_skips_lost_payload_jobs() {
    async {
        let fixture = PaidFixture::new();
        let provider = fixture.provider().await;
        let mut client = fixture.client().await;
        let request = client
            .propose(
                &fixture.proposal(),
                &hellas_channel::test_support::channel::program_content().await,
                None,
            )
            .await
            .unwrap();
        let response = accept_uploaded_fetch(&fixture, &provider, &client, &request).await;
        let lost = client
            .client()
            .await
            .unwrap()
            .accepted(&response)
            .await
            .unwrap();
        let delivered_proposal = fixture.proposal();
        let request = client
            .propose(
                &delivered_proposal,
                &hellas_channel::test_support::channel::program_content().await,
                None,
            )
            .await
            .unwrap();
        let response = accept_uploaded_fetch(&fixture, &provider, &client, &request).await;
        let delivered = client
            .client()
            .await
            .unwrap()
            .accepted(&response)
            .await
            .unwrap();
        assert_ne!(lost, delivered);
        let backend = Backend::default();
        run_accepted_work(&provider, &fixture.ready, &backend, delivered, None)
            .await
            .unwrap();
        let (transport, server) =
            hellas_channel::test_support::transport::transport_pair_without_write_authority(
                hellas_wire::TransportContext {
                    open_exporter: Some([8; 32]),
                    ..Default::default()
                },
                hellas_wire::TransportContext {
                    open_exporter: Some([8; 32]),
                    ..Default::default()
                },
            );
        let serving = hellas_channel::test_support::channel::serve_work(server, provider.clone());
        hellas_channel::work::fetch_result_stream(
            transport,
            &mut client,
            &fixture.ready,
            delivered,
            |_| Ok(()),
        )
        .await
        .unwrap();
        serving.abort();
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
        client
            .client()
            .await
            .unwrap()
            .store()
            .await
            .unwrap()
            .content_store()
            .close()
            .await;
        drop(client);

        let server = Endpoint::builder(presets::Minimal)
            .alpns(vec![Work::ALPN.as_bytes().to_vec()])
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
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
            let content = store.content_store();
            let client = ClientService::new(
                hellas_channel::test_support::context(),
                PaidEndpoint::recover(store, signer(1)).unwrap(),
            );
            fixture
                .advance_observer(&client.observer(), 2 + restart)
                .await;
            fixture.advance_observer(&provider, 2 + restart).await;
            let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[5; 32]))
                .await
                .unwrap();
            let mut session = PaidWorkSession {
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
                    timeout: Some(Duration::from_secs(5)),
                    context: std::sync::Arc::new(hellas_channel::test_support::context()),
                },
                descriptor: fixture.descriptor.clone(),
                policy: fixture.policy.clone(),
                dialer: Arc::new(ProviderDialer::new(
                    server.id(),
                    server.bound_sockets(),
                    endpoint.clone(),
                    trust.clone(),
                    std::sync::Arc::new(hellas_channel::test_support::context()),
                )),
                client,
                observer: None,
                needs_recovery: true,
            };
            assert!(
                session
                    .run(
                        None,
                        &hellas_channel::test_support::channel::program_content().await,
                        true,
                        None
                    )
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(!session.needs_recovery);
            assert_eq!(
                provider
                    .with_state(|state| state.ledger(hellas_kernel::Side::A).credited_cumulative())
                    .await
                    .unwrap(),
                PRICE
            );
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
                assert!(
                    session
                        .run(
                            None,
                            &hellas_channel::test_support::channel::program_content().await,
                            true,
                            None
                        )
                        .await
                        .unwrap()
                        .is_none()
                );
                assert_eq!(rpc_calls.load(Ordering::SeqCst), before);
            }
            assert_no_payloads(fixture.root.path());
            session.shutdown().await;
            session.args.content.close().await;
            drop(session);
            endpoint.close().await;
        }
        assert_eq!(backend.0.load(Ordering::SeqCst), 1);
        server.close().await;
        serving.await.unwrap();
    }
    .await;
}
