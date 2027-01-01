//! The outcome classifier decides what a buyer pays for a completed Fetch,
//! on normal completion and after a restart.
use super::*;
use crate::test_support::{PRICE, PaidFixture, signer};
use hellas_channel::work::{Admitted, BackendFault, WorkBackend, admission::WorkPermit};
use hellas_channel::work_close::CloseChannel as _;
use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent, OutputEvent};
use hellas_rpc::protocol::invocation::output::SignedOutput;

/// What the buyer pays for each signed answer: nothing for a credential
/// refusal, a rate limit, a server error or an exhausted account; the price
/// for a success and for the buyer's own 400.
const ANSWERS: [(u16, Option<u64>); 6] = [
    (401, None),
    (429, None),
    (500, None),
    (402, None),
    (200, Some(PRICE)),
    (400, Some(PRICE)),
];

/// A vendor that answers every request with `status` and a JSON error.
struct Answer(u16);
impl WorkBackend for Answer {
    fn try_admit(
        &self,
        backend: &hellas_channel::work::admission::BackendKey,
        _caller: hellas_auth::PublicKey,
    ) -> std::result::Result<WorkPermit, BackendFault> {
        Ok(WorkPermit::new(
            backend.domain(),
            Arc::new(tokio::sync::Semaphore::new(1))
                .try_acquire_owned()
                .unwrap(),
        ))
    }
    async fn execute(&self, input: Admitted) -> std::result::Result<SignedOutput, BackendFault> {
        use base64::Engine as _;
        let backend = hellas_channel::work::admission::BackendKey::of(input.invocation())?;
        let caller = input.invocation().request.runner_public_key;
        let (prepared, _, _, admission) = input
            .reserve(async { self.try_admit(&backend, caller) })
            .await?
            .into_parts_and_admission();
        let _running = admission
            .dispatch(hellas_channel::test_support::current())
            .await?;
        let http = |event| {
            hellas_rpc::fetch::encode_fetch_event_payload(&OutputEvent::Adaptor(
                AdaptorEvent::Http(event),
            ))
            .unwrap()
        };
        Ok(hellas_rpc::protocol::invocation::fetch::output(
            &[
                http(HttpResponseEvent::Head {
                    dropped_non_ascii: false,
                    status: self.0,
                    headers: vec![("content-type".into(), "application/json".into())],
                }),
                http(HttpResponseEvent::Body {
                    base64: base64::engine::general_purpose::STANDARD
                        .encode(r#"{"error":{"message":"vendor answer"}}"#),
                }),
            ],
            &hellas_rpc::fetch::encode_http_terminal(hellas_rpc::output::HttpFraming::Length)
                .unwrap(),
        )
        .unwrap()
        .sign(
            &prepared.request,
            &ProducerSigningKey::from_secret_bytes([2; 32]).unwrap(),
            65536,
        )
        .unwrap())
    }
}

pub(super) fn request_number(fixture: &PaidFixture) -> Arc<Request> {
    let home = hellas_private::StoreLocation::for_test(&fixture.root.path().join("client"));
    let database = hellas_storage::home::HomeDatabase::at(&home);
    Arc::new(Request::open(&database, Digest::hash(b"fetch")).unwrap())
}

pub(super) fn session(
    fixture: &PaidFixture,
    server: &Endpoint,
    dialer: Arc<ProviderDialer>,
    client: ClientService,
    content: hellas_store::content::DiskStore,
) -> PaidWorkSession {
    PaidWorkSession {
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
        dialer,
        client,
        observer: None,
    }
}

async fn credited(provider: &hellas_channel::work::WorkService) -> u64 {
    provider
        .with_state(|state| state.ledger(Side::A).credited_cumulative())
        .await
        .unwrap()
}

/// A completed job pays the price only when its outcome row pays. An unpaid
/// result still gives the caller the vendor's signed answer, and its job
/// ends without holding the price.
#[tokio::test]
async fn a_completed_fetch_pays_only_when_its_outcome_row_pays() {
    for (status, paid) in ANSWERS {
        let fixture = PaidFixture::new();
        let (mut client, provider) = fixture.services().await;
        let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[1; 32]))
            .await
            .unwrap();
        let mount = crate::paid_provider::MountedWork::with_backend(Answer(status));
        let (server, dialer, serving) =
            super::concurrency::serve_channel(&fixture, &endpoint, mount, &provider).await;
        let content = client
            .client()
            .await
            .unwrap()
            .store()
            .await
            .unwrap()
            .content_store();
        let mut session = session(&fixture, &server, dialer, client, content);
        let job = fetch_job();
        let key = ProducerSigningKey::from_secret_bytes([1; 32]).unwrap();
        let delivery = crate::daemon::testing::accepted_job(&session, &job, &key).await;
        let result = delivery.collect(None, None).await.unwrap();
        assert_eq!(result.payable, paid.is_some(), "{status}");
        let head = hellas_rpc::protocol::invocation::fetch::http_events(&result.output)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert!(
            matches!(head, HttpResponseEvent::Head { status: s, .. } if s == status),
            "{status}"
        );
        session.pay(result).await.unwrap();
        assert_eq!(credited(&provider).await, paid.unwrap_or(0), "{status}");
        session
            .with_state(|state| {
                assert_eq!(state.jobs().count(), 0, "{status}");
                assert_eq!(state.terminals().count(), 1, "{status}");
            })
            .await
            .unwrap();
        session.shutdown().await;
        session.args.content.close().await;
        drop(session);
        endpoint.close().await;
        server.close().await;
        assert!(serving.await.unwrap());
    }
}

/// After a crash between delivery and payment, settle from the saved decision.
#[tokio::test]
async fn a_restarted_buyer_settles_a_delivered_fetch_by_its_outcome_row() {
    for (status, paid) in ANSWERS {
        let fixture = PaidFixture::new();
        let (mut client, provider) = fixture.services().await;
        let proposal = fixture.proposal();
        use hellas_channel::work_store::channel::request::Status;
        let number = request_number(&fixture);
        let request = client
            .propose_for(
                &proposal,
                &hellas_channel::test_support::channel::program_content().await,
                Some(number.clone()),
            )
            .await
            .unwrap();
        let response =
            crate::test_support::accept_uploaded(&fixture, &provider, &client, &request).await;
        let work = client
            .client()
            .await
            .unwrap()
            .accepted(&response)
            .await
            .unwrap();
        let ready = provider.readiness().await.unwrap();
        hellas_channel::work::run_accepted_work(&provider, &ready, &Answer(status), work, None)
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
        let delivery =
            hellas_channel::work::fetch_result_stream(transport, &mut client, &ready, work, |_| {
                Ok(())
            })
            .await
            .unwrap();
        serving.abort();
        let phase = client
            .with_state(|state| state.job_by_id(work).unwrap().phase())
            .await
            .unwrap();
        assert_eq!(
            phase == hellas_channel::work_store::JobPhase::Verified,
            paid.is_some(),
            "{status}"
        );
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

        let store = fixture.store(Role::Client).await;
        let outcome = store
            .state()
            .job_by_id(work)
            .unwrap()
            .result()
            .unwrap()
            .0
            .outcome;
        assert_eq!(
            outcome == hellas_channel::model::work::WorkResultOutcome::Finished,
            paid.is_some(),
            "{status}"
        );
        let content = store.content_store();
        let mut client = ClientService::new(
            hellas_channel::test_support::context(),
            PaidEndpoint::recover(store, signer(1)).unwrap(),
        );
        fixture.advance_observer(&client.observer(), 2).await;
        fixture.advance_observer(&provider, 2).await;
        assert!(matches!(
            number.status().await.unwrap(),
            Status::Open { .. }
        ));
        if paid.is_some() {
            // Crash between signing and sending the certificate. The provider
            // knows nothing about it yet, but replay is already safe.
            client
                .client()
                .await
                .unwrap()
                .pay(work, hellas_channel::test_support::current())
                .await
                .unwrap();
            assert!(matches!(number.status().await.unwrap(),
                Status::Finished { transcript: Some(bytes), .. } if bytes == delivery.transcript));
            assert_eq!(credited(&provider).await, 0);
        }
        let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[5; 32]))
            .await
            .unwrap();
        let mount = crate::paid_provider::MountedWork::with_backend(Answer(status));
        let (server, dialer, serving) =
            super::concurrency::serve_channel(&fixture, &endpoint, mount, &provider).await;
        let mut session = session(&fixture, &server, dialer, client, content);
        session.recover_job(work).await.unwrap();
        assert_eq!(credited(&provider).await, paid.unwrap_or(0), "{status}");
        if paid.is_none() {
            assert!(matches!(number.status().await.unwrap(), Status::Try));
        }
        session
            .with_state(|state| assert_eq!(state.jobs().count(), 0, "{status}"))
            .await
            .unwrap();
        session.shutdown().await;
        session.args.content.close().await;
        drop(session);
        endpoint.close().await;
        server.close().await;
        // Retiring an unpaid result needs no provider exchange.
        assert_eq!(serving.await.unwrap(), paid.is_some(), "{status}");
    }
}
