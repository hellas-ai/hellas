use super::*;
use hellas_admission::Revision;
use hellas_authority::model::grant::budget::*;
use hellas_authority::model::grant::records::{GrantDef, Offer};
use hellas_authority::work_store::grant::NodeStore;
use hellas_private::StoreLocation;
use hellas_rpc::pb::work::GrantRefusal;
use hellas_rpc::{Assurance, Retention};
use hellas_wire::{MethodMarker, ServiceMarker, StreamTransport};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Semaphore;
use {
    hellas_authority::test_support::definition, hellas_authority::test_support::policy,
    hellas_channel::test_support::assert_err, hellas_channel::test_support::network,
};
mod connections;
mod stale_nonce;
pub(crate) use stale_nonce::expired_resend;

/// What a test answers in the provider's place, given the proposal.
pub(crate) use hellas_client::grant::test_hook::{ACCEPT_HOOK, AcceptHook};

pub use hellas_channel::test_support::principal;
pub fn provider_enrollment(seed: u8) -> ProviderEnrollmentBundle {
    hellas_channel::test_support::software_enrollment(
        seed,
        *iroh::SecretKey::from_bytes(&[seed; 32]).public().as_bytes(),
    )
}

pub fn pinned_offer(
    database: hellas_storage::home::HomeDatabase,
    grant: GrantDef,
    addresses: Vec<std::net::SocketAddr>,
) -> PinnedOffer {
    let signer = principal(2).1;
    let provider = provider_enrollment(2);
    let signed = SignedOffer::sign(
        Offer {
            network: network(),
            provider: provider.clone(),
            grant,
            generation: 0,
            sequence: 1,
            valid_until: UnixMillis(u64::MAX),
            addresses,
        },
        &signer,
    )
    .unwrap();
    UnpinnedOffer::decode(&signed.encode().unwrap(), UnixMillis(1000))
        .unwrap()
        .pin(&ProviderTrustAnchor::new(
            provider.content_id(),
            Assurance::ProducerSigned,
            Default::default(),
            database,
        ))
        .unwrap()
}
async fn setup(
    path: &std::path::Path,
    grant: GrantDef,
) -> (NodeStore, hellas_auth::authority::CredentialSecret) {
    let now = UnixMillis(1000);
    let (store, secret) = crate::test_node::bootstrap_node_with_credential(
        path,
        network(),
        Some(crate::grant_client::tests::provider_enrollment(2)),
        now,
    )
    .await
    .unwrap();
    let mut store = store;
    crate::test_node::provision(
        &mut store,
        (4, vec![Limit::new(Meter::Requests, Window::Total, 4)]),
        vec![(
            grant,
            vec![Limit::new(Meter::Requests, Window::Total, 3)],
            2,
        )],
    )
    .await;
    (store, secret)
}

use hellas_channel::test_support::backend::{Backend, Completion, Reply};
fn backend(slots: Arc<Semaphore>, calls: Arc<AtomicUsize>) -> Backend {
    Backend {
        slots,
        calls,
        finish: Completion::Immediate,
        reply: Reply::text("sdk-private-output", 1),
        ..Backend::default()
    }
}
struct Fixture {
    root: tempfile::TempDir,
    database: hellas_storage::home::HomeDatabase,
    content: hellas_store::content::DiskStore,
    service: GrantService,
    application: Arc<ClientProfile>,
    administrator: hellas_auth::authority::CredentialSecret,
    calls: Arc<AtomicUsize>,
    grant: GrantDef,
}
impl Fixture {
    async fn new() -> Self {
        Self::with_grant(definition(GrantId([1; 16]), principal(1).0)).await
    }
    async fn with_grant(grant: GrantDef) -> Self {
        let root = tempfile::tempdir().unwrap();
        let (subject, allowance) = (principal(1).0, grant.id);
        let (store, secret) = setup(&root.path().join("provider"), grant.clone()).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let backend = backend(Arc::new(Semaphore::new(2)), calls.clone());
        let content =
            hellas_authority::test_support::content_store(&root.path().join("provider")).await;
        let service = GrantService::new(
            store,
            Arc::new(principal(2).1),
            backend,
            vec![],
            hellas_channel::test_support::context(),
            content.clone(),
        )
        .unwrap();
        let application =
            crate::test_support::application_profile(&service.node(), &secret, subject, allowance)
                .await;
        let home = StoreLocation::for_test(&root.path().join("client"));
        Self {
            root,
            database: hellas_storage::home::HomeDatabase::at(&home),
            content,
            service,
            application,
            administrator: secret,
            calls,
            grant,
        }
    }
    fn options(&self) -> GrantSessionOptions {
        GrantSessionOptions {
            target: pinned_offer(self.database.clone(), self.grant.clone(), vec![]),
            principal: principal(1).0,
            signer: Arc::new(principal(1).1),
            application: self.application.clone(),
            database: self.database.clone(),
            // Control calls stay bounded independently of the signed job limit.
            control_timeout: std::time::Duration::from_secs(5),
            context: std::sync::Arc::new(hellas_channel::test_support::context()),
        }
    }
    async fn session(&self) -> crate::grant_client::GrantSession {
        crate::grant_client::GrantSession::open(
            self.options(),
            GrantTransport::Local(self.service.clone().into()),
        )
        .await
        .unwrap()
    }
    fn input(&self) -> PreparedInvocation {
        let contract = &hellas_rpc::FetchContract::http().unwrap();
        let events = hellas_rpc::fetch::build_input_events_with_retention(
            hellas_rpc::fetch::FetchTarget::Resource {
                resource: self.grant.policies[0].resource,
                operation: 0,
            },
            "http",
            "fetch",
            &request(),
            contract.manifest_id(),
            Assurance::ProducerSigned,
            &principal(1).1,
            Retention::Ephemeral,
        )
        .unwrap();
        hellas_rpc::protocol::invocation::fetch::prepare(
            &events,
            contract,
            hellas_auth::PublicKey::Secp256k1(
                hellas_authority::model::grant::records::grant_producer(&provider_enrollment(2))
                    .unwrap()
                    .to_bytes(),
            ),
            self.grant.policies[0]
                .invocation_policy
                .canonical_bytes()
                .unwrap(),
            [1; 32],
        )
        .unwrap()
    }
}
#[tokio::test]
async fn local_sessions_keep_authenticated_payloads_out_of_every_file() {
    let f = Fixture::new().await;
    let mut session = f.session().await;
    let progress = Arc::new(AtomicUsize::new(0));
    let seen = progress.clone();
    let result = session
        .run(
            "chat",
            f.input(),
            &hellas_channel::test_support::channel::program_content().await,
            Some(Arc::new(move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(progress.load(Ordering::SeqCst), 1);
    assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    assert_eq!(session.store_mut().next_nonce().await.unwrap(), 2);
    assert_eq!(
        hellas_rpc::ContentRef::for_bytes(&result.transcript),
        hellas_channel::model::work::rpc_content(result.result.transcript_content),
    );
    session.shutdown().await.unwrap();
    for path in hellas_channel::test_support::all_files(f.root.path()) {
        let bytes = std::fs::read(path).unwrap();
        for secret in [
            b"sdk-private-input".as_slice(),
            b"sdk-private-output".as_slice(),
        ] {
            assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        }
    }
}
#[tokio::test]
async fn lost_acceptance_recovers_before_the_deadline_without_replaying_input() {
    for probe_first in [false, true] {
        let f = Fixture::new().await;
        let live = hellas_channel::test_support::now().0;
        let mut session = f.session().await;
        let input = f.input();
        let offer = session.offer().clone();
        let channel = session.channel();
        let a = GrantJobAuthorizationV1 {
            channel_id: channel,
            generation: session.offer().offer().generation,
            grant_id: GrantId([1; 16]),
            grant_revision: Revision(1),
            resource_id: policy().resource,
            resource_revision: policy().revision,
            pricing_revision: policy().pricing.revision,
            work_policy_digest: hellas_channel::job::policy_digest(
                network(),
                channel.0,
                &policy().invocation_policy,
            )
            .unwrap(),
            input_content: hellas_rpc::ContentRef::for_bytes(&input.canonical_bytes().unwrap()),
            prepared_input_digest: hellas_channel::job::bound_prepared_input_digest(
                network(),
                channel.0,
                &input,
            )
            .unwrap(),
            proposal_nonce: 1,
            // The provider decides on the real clock.
            acceptance_deadline_ms: UnixMillis(live + 20_000),
            request_commitment: input.request.commitment().unwrap(),
            environment_commitment: hellas_rpc::FetchContract::http().unwrap().manifest_id(),
            terminal_deadline_ms: UnixMillis(live + 40_000),
            delivery_deadline_ms: UnixMillis(live + 45_000),
        };
        let tracking_input = crate::job::JobInput::Fetch {
            target: hellas_rpc::fetch::FetchTarget::Resource {
                resource: a.resource_id,
                operation: 0,
            },
            contract: hellas_rpc::FetchContract::http().unwrap(),
            service: "http".into(),
            method: "fetch".into(),
            request: request(),
            assurance: Assurance::ProducerSigned,
        };
        let terms = crate::execution::ExecutionTerms::Grant {
            resource: a.resource_id,
        };
        let path = f.root.path().join("tracked-attempt");
        let mut attempt =
            crate::execution::ExecutionAttempt::open(&path, &tracking_input, terms).unwrap();
        attempt
            .bind_target(crate::execution::ExecutionTarget {
                network: network(),
                provider: hellas_client::ProviderAddress::of(&offer.offer().provider).unwrap(),
            })
            .unwrap();
        drop(attempt);
        let id = grant_work_id(network(), &a);
        let mut marker: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        marker["channel"] = serde_json::to_value(channel).unwrap();
        marker["authorization"] = serde_json::json!(a.encode());
        marker["work"] = serde_json::json!(id.as_bytes());
        hellas_private::write_atomically(&path, ".writing", &serde_json::to_vec(&marker).unwrap())
            .unwrap();
        let mut attempt =
            crate::execution::ExecutionAttempt::open_existing(&path, &tracking_input, terms)
                .unwrap();
        let signature = session
            .store_mut()
            .propose(&offer, a, &input, &principal(1).1, UnixMillis(live), None)
            .await
            .unwrap();
        if probe_first {
            // The lookup overtakes the original proposal. An early miss cannot
            // release the nonce or mark the tracked attempt rejected.
            assert!(matches!(
                crate::execution::ExecutionSession::Grant(&mut session)
                    .recover(&mut attempt)
                    .await,
                Err(crate::execution::ExecutionError::Grant(
                    GrantClientError::RecoveryTooEarly
                ))
            ));
            assert_eq!(session.book().await.unwrap().pending_proposal(), Some(id));
            assert!(session.store_mut().next_nonce().await.is_err());
            assert_eq!(
                attempt.inspect().unwrap().acceptance,
                crate::execution::Acceptance::Unknown
            );
            assert_eq!(f.calls.load(Ordering::SeqCst), 0);
        }
        let caller = f
            .service
            .node()
            .authenticate_session(
                &f.application.credential,
                hellas_authority::node::SessionKey::Node(&principal(1).1),
            )
            .await
            .unwrap();
        let work = f.service.for_caller(caller, f.application.authorization);
        let request = AcceptWorkRequest {
            route: Some(WorkRoute::grant(channel.0)),
            authorization: a.encode(),
            client_signature: signature.bytes().to_vec(),
            prepared_input: input.canonical_bytes().unwrap(),
        };
        let response =
            hellas_authority::test_support::accept_grant(&work, &request, &principal(1).1).await;
        assert!(matches!(
            response.outcome,
            Some(accept_work_response::Outcome::Accepted(_))
        ));
        drop(session); // Crash before recording the seller’s acceptance.
        let mut resumed = f.session().await;
        assert!(matches!(
            resumed
                .run(
                    "chat",
                    f.input(),
                    &hellas_channel::test_support::channel::program_content().await,
                    None,
                    None,
                    None,
                )
                .await,
            Err(GrantClientError::RecoveryRequired)
        ));
        let facts = crate::execution::ExecutionSession::Grant(&mut resumed)
            .recover(&mut attempt)
            .await
            .unwrap();
        assert_eq!(facts.work, Some(id));
        assert_eq!(facts.acceptance, crate::execution::Acceptance::Accepted);
        assert!(resumed.now() < a.acceptance_deadline_ms);
        assert_eq!(resumed.store_mut().next_nonce().await.unwrap(), 2);
        // Once the provider may have forgotten a job, its refusal says nothing
        // about whether the job ran.
        let now = resumed.now();
        let late = GrantJobAuthorizationV1 {
            proposal_nonce: 2,
            acceptance_deadline_ms: UnixMillis(now.0 + 1),
            terminal_deadline_ms: UnixMillis(now.0 + 2),
            delivery_deadline_ms: UnixMillis(now.0 + 3),
            ..a
        };
        resumed
            .store_mut()
            .propose(&offer, late, &input, &principal(1).1, now, None)
            .await
            .unwrap();
        let clock = hellas_channel::test_support::context();
        commonware_runtime::Clock::sleep(&clock, std::time::Duration::from_millis(10)).await;
        assert_eq!(resumed.recover().await.unwrap(), None);
        assert_eq!(resumed.store_mut().next_nonce().await.unwrap(), 3);
        resumed.shutdown().await.unwrap();
        assert!(f.calls.load(Ordering::SeqCst) <= 1);
    }
}

#[tokio::test]
async fn remote_grant_session_authenticates_an_independent_client_transport() {
    use hellas_rpc::services::work::Work;
    use hellas_wire::Dispatcher;
    let f = Fixture::new().await;
    let provider = Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(iroh::SecretKey::from_bytes(&[2; 32]))
        .alpns(vec![Work::ALPN.as_bytes().to_vec()])
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let client = Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(iroh::SecretKey::from_bytes(&[9; 32]))
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let server_endpoint = provider.clone();
    let service = f.service.clone();
    let serve = tokio::spawn(async move {
        let connection = server_endpoint.accept().await.unwrap().await.unwrap();
        let transport = IrohTransport::new(connection);
        let signer = principal(2).1;
        let provider = provider_enrollment(2);
        let server = crate::work_router::WorkRouter::grants(
            service,
            hellas_channel::test_support::context(),
        )
        .accept_iroh(
            &transport,
            crate::test_identity::OpenProof(provider.clone(), signer),
        )
        .await
        .unwrap();
        while let Some(inbound) = transport.accept().await.unwrap() {
            Dispatcher::<IrohTransport>::dispatch(&server, inbound)
                .await
                .unwrap();
        }
    });
    let mut options = f.options();
    options.target = pinned_offer(
        options.database.clone(),
        options.target.offer().grant.clone(),
        provider.addr().ip_addrs().copied().collect(),
    );
    let mut session =
        crate::grant_client::GrantSession::open(options, GrantTransport::Remote(client.clone()))
            .await
            .unwrap();
    let result = session
        .run(
            "chat",
            f.input(),
            &hellas_channel::test_support::channel::program_content().await,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        hellas_rpc::ContentRef::for_bytes(&result.transcript),
        hellas_channel::model::work::rpc_content(result.result.transcript_content),
    );
    serve.abort();
    assert!(serve.await.unwrap_err().is_cancelled());
    session.shutdown().await.unwrap();
    f.service.drain().await.unwrap();
    client.close().await;
    provider.close().await;
}

#[tokio::test]
async fn completed_jobs_reconcile_ram_before_the_delivery_window_expires() {
    let mut definition = definition(GrantId([1; 16]), principal(1).0);
    let hellas_rpc::protocol::invocation::Admission::Fetch { admission } =
        &mut definition.policies[0].invocation_policy.admissions[0]
    else {
        unreachable!()
    };
    admission.limits.max_spool_bytes = 32 << 20;
    let f = Fixture::with_grant(definition).await;
    let mut session = f.session().await;
    for _ in 0..3 {
        session
            .run(
                "chat",
                f.input(),
                &hellas_channel::test_support::channel::program_content().await,
                None,
                None,
                None,
            )
            .await
            .unwrap();
    }
    assert_eq!(f.calls.load(Ordering::SeqCst), 3);
    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn recovered_metadata_is_bound_to_the_requested_job_channel_and_provider() {
    let f = Fixture::new().await;
    let mut session = f.session().await;
    let output = session
        .run(
            "chat",
            f.input(),
            &hellas_channel::test_support::channel::program_content().await,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let channel = session.channel();
    let target = GrantTarget::from_offer(&f.options().target);
    let signature = principal(2)
        .1
        .sign_digest(output.result.digest(network(), channel.0))
        .unwrap();
    let refused = WorkRefused {
        code: WorkRefusalCode::Declined as i32,
        reason: String::new(),
        grant: Some(GrantRefusal {
            code: GrantRefusalCode::OutputUnavailable as i32,
            current_revision: 0,
            terminal: Some(Box::new(GrantTerminalMetadata {
                work_id: output.work_id.as_bytes().to_vec(),
                state: GrantTerminalState::Finished as i32,
                result: output.result.encode(),
                provider_signature: signature.bytes().to_vec(),
            })),
            limit: None,
            proposal_nonce_high_water: 0,
        }),
    };
    assert!(matches!(
        refusal_error(&refused, Some((&target, channel, output.work_id))).unwrap(),
        GrantClientError::Refused {
            terminal: Some(_),
            ..
        }
    ));
    assert_err!(
        refusal_error(&refused, None),
        GrantClientError::Protocol(GrantProtocolError::UnexpectedTerminalMetadata)
    );
    #[derive(Clone, Copy, Debug)]
    enum Tamper {
        Work,
        Signature,
        State,
        Result,
        Channel,
    }
    for change in [
        Tamper::Work,
        Tamper::Signature,
        Tamper::State,
        Tamper::Result,
        Tamper::Channel,
    ] {
        let mut forged = refused.clone();
        let terminal = forged.grant.as_mut().unwrap().terminal.as_mut().unwrap();
        let mut request_channel = channel;
        match change {
            Tamper::Work => terminal.work_id[0] ^= 1,
            Tamper::Signature => terminal.provider_signature[0] ^= 1,
            Tamper::State => terminal.state = GrantTerminalState::Unspecified as i32,
            Tamper::Result => terminal.result[0] ^= 1,
            Tamper::Channel => request_channel = ChannelId(Digest::hash(b"other-channel")),
        }
        let result = refusal_error(&forged, Some((&target, request_channel, output.work_id)));
        match change {
            Tamper::Work | Tamper::State => assert_err!(
                result,
                GrantClientError::Protocol(GrantProtocolError::TerminalMetadata)
            ),
            Tamper::Signature | Tamper::Channel => {
                assert_err!(result, GrantClientError::Signature(_))
            }
            Tamper::Result => assert_err!(result, GrantClientError::Work(_)),
        }
    }
    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_open_never_discloses_standing_or_writes_to_the_home() {
    use hellas_rpc::services::work::{Open, Work};
    for missing in [false, true] {
        let f = Fixture::new().await;
        let provider = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .secret_key(iroh::SecretKey::from_bytes(&[2; 32]))
            .alpns(vec![Work::ALPN.as_bytes().to_vec()])
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let client = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .secret_key(iroh::SecretKey::from_bytes(&[1; 32]))
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let endpoint = provider.clone();
        let (finished, client_finished) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            let transport = IrohTransport::new(connection);
            let inbound = transport.accept().await.unwrap().unwrap();
            assert_eq!(inbound.method_id, Open::METHOD_ID);
            let response = hellas_rpc::call::dispatch_unary_with_context::<
                IrohTransport,
                Open,
                _,
                _,
                _,
            >(inbound, move |_, _| async move {
                if missing {
                    Err(hellas_wire::WireStatus::new(
                        hellas_wire::WireCode::Unimplemented,
                        "Open unavailable",
                    ))
                } else {
                    Ok(hellas_rpc::pb::execute::OpenResponse {
                        provider_genesis: crate::grant_client::tests::provider_enrollment(3)
                            .canonical_bytes(),
                        proof: None,
                    })
                }
            })
            .await;
            client_finished.await.unwrap();
            // The client has asserted the exact Open refusal before signaling.
            // Dropping that refused connection may beat the final QUIC ACK on
            // the server, even though the client received the whole response.
            // Only that known close race is benign; retain all other failures.
            assert!(
                response.is_ok()
                    || matches!(&response, Err(hellas_wire::TransportError::Io(message))
                        if message == "close: connection lost"),
                "unexpected Open response failure: {response:?}",
            );
            // A refused client closes its connection instead of sending more.
            assert!(
                transport.connection().accept_bi().await.is_err(),
                "client sent another request after failed Open"
            );
        });
        let mut options = f.options();
        options.target = pinned_offer(
            options.database.clone(),
            options.target.offer().grant.clone(),
            provider.addr().ip_addrs().copied().collect(),
        );
        let home = options.database.home().clone();
        let result = GrantSession::open(options, GrantTransport::Remote(client.clone())).await;
        if missing {
            assert_err!(result, GrantClientError::Client(hellas_client::ClientError::Wire { source, .. }) if source.code() == hellas_wire::WireCode::Unimplemented);
        } else {
            assert_err!(result, GrantClientError::Client(hellas_client::ClientError::Protocol(message)) if message.starts_with("provider genesis pin mismatch"));
        }
        assert!(!home.exists());
        assert_eq!(f.calls.load(Ordering::SeqCst), 0);
        finished.send(()).unwrap();
        server.await.unwrap();
        client.close().await;
        provider.close().await;
    }
}

/// The signed request to the test resource; its body's input is
/// `sdk-private-input`.
fn request() -> Vec<u8> {
    serde_json::to_vec(&hellas_authority::test_support::http_body(
        policy().http().unwrap(),
        br#"{"model":"fixture","input":"sdk-private-input","max_tokens":8}"#,
    ))
    .unwrap()
}

/// Open while the store holds back its first commit.
pub(crate) async fn delayed_open_keeps_response_arrival_clock<H>(
    arm: impl FnOnce(&std::path::Path) -> H,
) {
    let f = Fixture::new().await;
    let _hook = arm(f.options().database.home());
    let session = f.session().await;
    assert!(session.now().0 >= session.standing_now().0 + 500);
    session.shutdown().await.unwrap();
}
