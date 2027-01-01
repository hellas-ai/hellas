use super::*;
use crate::test_support::{BODY, PRICE, PaidFixture, signer};
use hellas_channel::work::{BackendFault, WorkBackend, run_accepted_work};
use hellas_channel::work_close::CloseChannel as _;
use hellas_rpc::fetch::encode_fetch_event_payload;
use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent, OutputEvent};
use hellas_rpc::protocol::invocation::output::SignedOutput;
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
    ) -> Result<SignedOutput, hellas_channel::work::BackendFault> {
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
                    dropped_non_ascii: false,
                    status: 200,
                    headers: vec![],
                }),
                http(HttpResponseEvent::Body {
                    base64: base64::engine::general_purpose::STANDARD.encode(RESPONSE),
                }),
            ],
            &hellas_rpc::fetch::encode_http_terminal(hellas_rpc::output::HttpFraming::Length)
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

#[tokio::test]
async fn restart_pays_verified_fetch_once_and_cancels_lost_payload_jobs() {
    use hellas_channel::work_store::channel::request::Status;
    for numbered in [false, true] {
        let fixture = PaidFixture::new();
        let (mut client, provider) = fixture.services().await;
        let delivered_proposal = fixture.proposal();
        let request = client
            .propose(
                &delivered_proposal,
                &hellas_channel::test_support::channel::program_content().await,
            )
            .await
            .unwrap();
        let response =
            crate::test_support::accept_uploaded(&fixture, &provider, &client, &request).await;
        let delivered = client
            .client()
            .await
            .unwrap()
            .accepted(&response)
            .await
            .unwrap();
        let backend = Backend::default();
        let ready = provider.readiness().await.unwrap();
        run_accepted_work(&provider, &ready, &backend, delivered, None)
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
            &ready,
            delivered,
            |_| Ok(()),
        )
        .await
        .unwrap();
        hellas_channel::test_support::channel::stop(serving).await;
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
        // The provider accepts another job, and its answer gets lost.
        let number = numbered.then(|| super::outcome::request_number(&fixture));
        let request = client
            .propose_for(
                &fixture.proposal(),
                &hellas_channel::test_support::channel::program_content().await,
                number.clone(),
            )
            .await
            .unwrap();
        crate::test_support::accept_uploaded(&fixture, &provider, &client, &request).await;
        let (lost, deadlines) = client
            .with_state(|s| {
                let id = s.job_book().pending_proposal().unwrap();
                let job = s.job_by_id(id).unwrap();
                (id, s.channel().deadlines(job.authorization()).unwrap())
            })
            .await
            .unwrap();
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

        // The provider lost its worker between marking the run and saving a result.
        provider.begin_run(lost, &ready).await.unwrap();
        provider
            .drive()
            .unwrap()
            .store()
            .await
            .unwrap()
            .content_store()
            .close()
            .await;
        drop(provider);
        let provider = fixture.provider().await;
        assert!(
            provider
                .with_state(|state| state.job_is_indeterminate(lost))
                .await
                .unwrap()
        );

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
            fixture.config.database.clone(),
        );
        let serving = tokio::spawn({
            let server = server.clone();
            let provider = provider.clone();
            async move {
                let mut tasks = tokio::task::JoinSet::new();
                while let Some(incoming) = server.accept().await {
                    let bundle = bundle.clone();
                    let key = key.clone();
                    let provider = provider.clone();
                    tasks.spawn(async move {
                        let transport = IrohTransport::new(incoming.await.unwrap());
                        serve_open::<hellas_rpc::services::work::Open>(&transport, bundle, key)
                            .await;
                        let handler = WorkServer(provider);
                        while let Ok(Some(inbound)) = transport.accept().await {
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
            assert_eq!(store.state().job_by_id(lost).is_some(), restart == 0);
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
            // Even past acceptance, lookup can recover the signature
            // without the Fetch input that was lost in the crash.
            let height = deadlines.acceptance.get() + 1 + restart;
            fixture.advance_observer(&client.observer(), height).await;
            fixture.advance_observer(&provider, height).await;
            let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[5; 32]))
                .await
                .unwrap();
            let dialer = Arc::new(ProviderDialer::new(
                server.id(),
                server.bound_sockets(),
                endpoint.clone(),
                trust.clone(),
                std::sync::Arc::new(hellas_channel::test_support::context()),
            ));
            let mut session = super::outcome::session(&fixture, &server, dialer, client, content);
            assert_eq!(session.answer_pending().await.unwrap(), restart == 0);
            let remaining = session
                .with_state(|state| unfinished(state).map(JobState::work_id).collect::<Vec<_>>())
                .await
                .unwrap();
            if restart == 0 {
                assert_eq!(remaining.len(), 2);
                assert!(remaining.contains(&delivered) && remaining.contains(&lost));
            } else {
                assert!(remaining.is_empty());
            }
            for work in remaining {
                if numbered && work == lost {
                    assert!(session.cancel_job(work).await.unwrap());
                } else {
                    session.recover_job(work).await.unwrap();
                }
            }
            if let Some(number) = &number {
                assert!(matches!(number.status().await.unwrap(), Status::Unclear));
            }
            let settled = |state: &Channel| {
                let payer = hellas_kernel::Side::A;
                assert!(matches!(
                    state.terminal_by_id(lost).map(|job| &job.outcome),
                    Some(hellas_channel::work_store::TerminalOutcome::Indeterminate)
                ));
                assert_eq!(state.ledger(payer).credited_cumulative(), PRICE);
                let cap = state.channel().payment_terms().side[payer.index()].cap;
                state.check_capacity(payer, cap - PRICE).unwrap();
            };
            provider.with_state(settled).await.unwrap();
            session.with_state(settled).await.unwrap();
            if restart == 1 {
                assert!(session.cancel_job(lost).await.unwrap());
                // Recovery starts no job, even when the input has arrived.
                let unsent = session
                    .client
                    .propose(
                        &fixture.proposal(),
                        &hellas_channel::test_support::channel::program_content().await,
                    )
                    .await
                    .unwrap();
                let (request, _upload) = crate::test_support::upload_paid_input(
                    &fixture,
                    &provider,
                    &session.client,
                    &unsent,
                )
                .await;
                assert!(!session.answer_pending().await.unwrap());
                session.with_state(settled).await.unwrap();
                let late = provider.accept(&request, None).await.unwrap();
                assert!(matches!(
                    late.outcome,
                    Some(hellas_rpc::pb::work::accept_work_response::Outcome::Refused(_))
                ));
                let last = provider
                    .with_state(|s| s.proposal_nonce_high_water(hellas_kernel::Side::A))
                    .await
                    .unwrap();
                assert_eq!(last, 2);
                // Only the older, accepted job can hold up close until its payment deadline.
                fixture
                    .advance_observer(&session.client.observer(), deadlines.payment.get() + 1)
                    .await;
                let mut buyer = session.client.client().await.unwrap();
                let mut store = buyer.store().await.unwrap();
                hellas_channel::work_close::prepare_start(&mut store, &signer(1))
                    .await
                    .unwrap();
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
}
