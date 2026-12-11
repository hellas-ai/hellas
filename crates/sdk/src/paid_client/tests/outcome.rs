//! The outcome classifier decides what a buyer pays for a completed Fetch,
//! on normal completion and after a restart.
use super::*;
use crate::test_support::{BODY, PRICE, PaidFixture, signer};
use hellas_channel::work::{Admitted, BackendFault, WorkBackend, admission::WorkPermit};
use hellas_channel::work_close::CloseChannel as _;
use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent, OutputEvent};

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
    async fn execute(
        &self,
        input: Admitted,
    ) -> std::result::Result<Vec<hellas_rpc::OutputEventEnvelope>, BackendFault> {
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

fn session(
    fixture: &PaidFixture,
    server: &Endpoint,
    dialer: Arc<ProviderDialer>,
    client: ClientService,
    content: hellas_store::content::DiskStore,
    needs_recovery: bool,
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
        policy: fixture.policy.clone(),
        dialer,
        client,
        observer: None,
        needs_recovery,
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
        let provider = fixture.provider().await;
        let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[1; 32]))
            .await
            .unwrap();
        let mount = crate::paid_provider::MountedWork::with_backend(Answer(status));
        let (server, dialer, serving) =
            super::concurrency::serve_channel(&fixture, &endpoint, mount, &provider).await;
        let mut client = fixture.client().await;
        let content = client
            .client()
            .await
            .unwrap()
            .store()
            .await
            .unwrap()
            .content_store();
        let mut session = session(&fixture, &server, dialer, client, content, false);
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
        let delivery = session
            .propose_job(&job, &key, &Arc::new(AtomicBool::new(false)), None)
            .await
            .unwrap();
        let result = delivery.collect(None, None, None, None).await.unwrap();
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
        let result = session.pay(result).await.unwrap();
        assert_eq!(result.credited_cumulative, paid.unwrap_or(0), "{status}");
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
        serving.await.unwrap();
    }
}

/// A buyer that restarts after a delivery committed, before accepting it,
/// settles from the journal's classified result: an unpayable result can
/// never be verified for payment and is retired unpaid; a payable one is
/// paid once.
#[tokio::test]
async fn a_restarted_buyer_settles_a_delivered_fetch_by_its_outcome_row() {
    for (status, paid) in ANSWERS {
        let fixture = PaidFixture::new();
        let provider = fixture.provider().await;
        let mut client = fixture.client().await;
        let proposal = fixture.proposal();
        let request = client
            .propose(
                &proposal,
                &hellas_channel::test_support::channel::program_content().await,
                None,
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
        hellas_channel::work::run_accepted_work(
            &provider,
            &fixture.ready,
            &Answer(status),
            work,
            None,
        )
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
            work,
            |_| Ok(()),
        )
        .await
        .unwrap();
        serving.abort();
        // The journal refuses to verify an unpayable result for payment.
        let verified = client
            .client()
            .await
            .unwrap()
            .verified(work, &proposal.prepared_input)
            .await;
        assert_eq!(verified.is_ok(), paid.is_some(), "{status}");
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
        let client = ClientService::new(
            hellas_channel::test_support::context(),
            PaidEndpoint::recover(store, signer(1)).unwrap(),
        );
        fixture.advance_observer(&client.observer(), 2).await;
        fixture.advance_observer(&provider, 2).await;
        let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[5; 32]))
            .await
            .unwrap();
        let mount = crate::paid_provider::MountedWork::with_backend(Answer(status));
        let (server, dialer, serving) =
            super::concurrency::serve_channel(&fixture, &endpoint, mount, &provider).await;
        let mut session = session(&fixture, &server, dialer, client, content, true);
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
        assert!(!session.needs_recovery, "{status}");
        assert_eq!(credited(&provider).await, paid.unwrap_or(0), "{status}");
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
        if paid.is_some() {
            serving.await.unwrap();
        } else {
            serving.abort();
        }
    }
}
