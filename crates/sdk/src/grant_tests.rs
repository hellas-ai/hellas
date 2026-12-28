//! Local and remote grant sessions backed by the SDK's real provider service.
use futures::StreamExt;
use hellas_admission::Revision;
use hellas_auth::{
    Digest,
    authority::{GrantId, UnixMillis},
};
use hellas_authority::{
    grant_service::GrantService,
    model::grant::{
        ChannelId, GrantJobAuthorizationV1,
        budget::*,
        grant_work_id,
        records::{GrantDef, Offer, SignedOffer},
    },
    test_support::{definition, policy},
    work_store::grant::NodeStore,
};
use hellas_channel::{
    model::work::PrivateRecord,
    test_support::{
        assert_err,
        backend::{Backend, Completion, Reply},
        network, principal,
    },
};
use hellas_client::{
    ProviderTrustAnchor,
    grant::{
        ClientProfile, GrantClientError, GrantProtocolError, GrantSession, GrantSessionOptions,
        GrantTarget, GrantTransport, GrantWorkResult, PinnedOffer, UnpinnedOffer, refusal_error,
    },
};
use hellas_private::StoreLocation;
use hellas_rpc::{
    Assurance, ProviderEnrollmentBundle, Retention,
    pb::work::{
        AcceptWorkRequest, AcceptWorkResponse, GrantRefusal, GrantRefusalCode,
        GrantTerminalMetadata, GrantTerminalState, WorkRefusalCode, WorkRefused, WorkRoute,
        accept_work_response,
    },
    protocol::invocation::PreparedInvocation,
};
use hellas_wire::{MethodMarker, ServiceMarker, StreamTransport, iroh::IrohTransport};
use iroh::Endpoint;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::sync::Semaphore;

mod connections;
mod stale_nonce;
pub(crate) use stale_nonce::expired_resend;

fn provider_enrollment(seed: u8) -> ProviderEnrollmentBundle {
    hellas_channel::test_support::software_enrollment(
        seed,
        *iroh::SecretKey::from_bytes(&[seed; 32]).public().as_bytes(),
    )
}

fn pinned_offer(grant: GrantDef, addresses: Vec<String>) -> PinnedOffer {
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
            std::sync::Arc::new(crate::test_support::SoftwareOnly),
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
        Some(provider_enrollment(2)),
        now,
    )
    .await
    .unwrap();
    let mut store = store;
    crate::test_node::provision(
        &mut store,
        &secret,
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
        Self {
            root,
            content,
            service,
            application,
            administrator: secret,
            calls,
            grant,
        }
    }
    fn options(&self) -> GrantSessionOptions {
        let location = StoreLocation::for_test(&self.root.path().join("client"));
        GrantSessionOptions {
            target: pinned_offer(self.grant.clone(), vec![]),
            principal: principal(1).0,
            signer: Arc::new(principal(1).1),
            application: self.application.clone(),
            journal_root: location,
            // Control calls stay bounded independently of the signed job limit.
            control_timeout: std::time::Duration::from_secs(5),
            context: std::sync::Arc::new(hellas_channel::test_support::context()),
        }
    }
    async fn session(&self) -> GrantSession {
        GrantSession::open(
            self.options(),
            GrantTransport::Local(self.service.clone().into()),
        )
        .await
        .unwrap()
    }
    async fn run(&self, session: &mut GrantSession) -> Result<GrantWorkResult, GrantClientError> {
        session
            .run(
                "chat",
                self.input(),
                &hellas_channel::test_support::channel::program_content().await,
                None,
                None,
                None,
            )
            .await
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

/// Authorize `input` under the fixture grant, with its deadlines set from `now`.
fn authorize(
    channel: ChannelId,
    generation: u64,
    proposal_nonce: u64,
    now: UnixMillis,
    input: &PreparedInvocation,
) -> GrantJobAuthorizationV1 {
    let policy = policy();
    GrantJobAuthorizationV1 {
        channel_id: channel,
        generation,
        grant_id: GrantId([1; 16]),
        grant_revision: Revision(1),
        resource_id: policy.resource,
        resource_revision: policy.revision,
        pricing_revision: policy.pricing.revision,
        work_policy_digest: hellas_channel::job::policy_digest(
            network(),
            channel.0,
            &policy.invocation_policy,
        )
        .unwrap(),
        input_content: hellas_rpc::ContentRef::for_bytes(&input.canonical_bytes().unwrap()),
        prepared_input_digest: hellas_channel::job::bound_prepared_input_digest(
            network(),
            channel.0,
            input,
        )
        .unwrap(),
        proposal_nonce,
        acceptance_deadline_ms: UnixMillis(now.0 + 20_000),
        request_commitment: input.request.commitment().unwrap(),
        environment_commitment: hellas_rpc::FetchContract::http().unwrap().manifest_id(),
        terminal_deadline_ms: UnixMillis(now.0 + 40_000),
        delivery_deadline_ms: UnixMillis(now.0 + 45_000),
    }
}
async fn accept(
    service: &GrantService,
    application: &ClientProfile,
    a: &GrantJobAuthorizationV1,
    signature: &[u8],
    input: &PreparedInvocation,
) {
    let signer = principal(1).1;
    let caller = service
        .node()
        .authenticate_session(
            &application.credential,
            hellas_authority::node::SessionKey::Node(&signer),
        )
        .await
        .unwrap();
    let work = service.for_caller(caller, application.authorization);
    let request = AcceptWorkRequest {
        route: Some(WorkRoute::grant(a.channel_id.0)),
        authorization: a.encode(),
        client_signature: signature.to_vec(),
        prepared_input: input.canonical_bytes().unwrap(),
    };
    let response = hellas_authority::test_support::accept_grant(&work, &request, &signer).await;
    assert!(
        matches!(
            response.outcome,
            Some(accept_work_response::Outcome::Accepted(_))
        ),
        "{response:?}"
    );
}

#[tokio::test]
async fn local_sessions_keep_authenticated_payloads_out_of_journals() {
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
    assert_eq!(session.store().next_nonce().unwrap(), 2);
    assert_eq!(result.events.len(), 2);
    session.shutdown().await.unwrap();
    drop(session);
    fn check(path: &std::path::Path) {
        for entry in std::fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                check(&path);
            } else {
                let bytes = std::fs::read(path).unwrap();
                for secret in [
                    b"sdk-private-input".as_slice(),
                    b"sdk-private-output".as_slice(),
                ] {
                    assert!(!bytes.windows(secret.len()).any(|window| window == secret));
                }
            }
        }
    }
    check(f.root.path());
}
/// Resolving a lost acceptance after its deadline is decided at the store,
/// with literal times, by `lost_body_probe_returns_the_old_cosignature_or_a_conclusive_expiry`.
#[tokio::test]
async fn lost_acceptance_recovers_before_the_deadline_without_replaying_input() {
    for probe_first in [false, true] {
        let f = Fixture::new().await;
        let live = hellas_channel::test_support::now().0;
        let mut session = f.session().await;
        let input = f.input();
        let offer = session.offer().clone();
        let channel = session.store().channel().id;
        let generation = session.store().channel().generation;
        // The provider decides on the real clock.
        let a = authorize(channel, generation, 1, UnixMillis(live), &input);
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
        let file = f.root.path().join("tracked-attempt");
        let job = crate::job::Job::from_input(0, tracking_input).unwrap();
        let options = f.options();
        let stored = crate::engine::Stored::selected(&options, a.resource_id, &job, &file);
        let stored = stored.await.unwrap();
        let mut attempt = stored.open().await.unwrap();
        attempt
            .bind_target(crate::execution::ExecutionTarget {
                network: network(),
                provider: hellas_client::ProviderAddress::of(&offer.offer().provider).unwrap(),
            })
            .await
            .unwrap();
        drop(attempt);
        let id = grant_work_id(network(), &a);
        let mut marker = stored.record().await.unwrap();
        marker.channel = Some(channel.0.as_bytes().into());
        marker.generation = Some(a.generation.to_be_bytes().into());
        marker.authorization = Some(a.encode());
        marker.work = Some(id.as_bytes().into());
        stored.seed(&marker).await;
        let mut attempt = stored.reopen().await.unwrap();
        let signature = session
            .store_mut()
            .propose(&offer, a, &input, &principal(1).1, UnixMillis(live), None)
            .await
            .unwrap();
        if probe_first {
            // The lookup overtakes the original proposal. An early miss cannot
            // release the nonce or mark the tracked attempt rejected.
            assert!(matches!(
                crate::engine::Session::Grant(&mut session)
                    .recover(&mut attempt)
                    .await,
                Err(crate::execution::ExecutionError::Grant(
                    GrantClientError::RecoveryTooEarly
                ))
            ));
            assert_eq!(session.store().book().pending_proposal(), Some(id));
            assert!(session.store().next_nonce().is_err());
            assert_eq!(
                attempt.inspect().await.unwrap().acceptance,
                crate::execution::Acceptance::Unknown
            );
            assert_eq!(f.calls.load(Ordering::SeqCst), 0);
        }
        accept(&f.service, &f.application, &a, signature.bytes(), &input).await;
        drop(session); // Crash before recording the seller’s acceptance.
        let mut resumed = f.session().await;
        assert!(matches!(
            f.run(&mut resumed).await,
            Err(GrantClientError::RecoveryRequired)
        ));
        let facts = crate::engine::Session::Grant(&mut resumed)
            .recover(&mut attempt)
            .await
            .unwrap();
        assert_eq!(facts.work, Some(id));
        assert_eq!(facts.acceptance, crate::execution::Acceptance::Accepted);
        assert!(resumed.now() < a.acceptance_deadline_ms);
        assert!(resumed.store().book().pending_proposal().is_none());
        assert_eq!(resumed.store().next_nonce().unwrap(), 2);

        // Crash after recording a refusal, before the channel forgets its proposal.
        let refused = GrantJobAuthorizationV1 {
            proposal_nonce: 2,
            ..a
        };
        let id = grant_work_id(network(), &refused);
        marker.authorization = Some(refused.encode());
        marker.work = Some(id.as_bytes().into());
        marker.disposition = Some(0);
        let file = f.root.path().join("refused-attempt");
        let stored = crate::engine::Stored::selected(&options, a.resource_id, &job, &file);
        let stored = stored.await.unwrap();
        stored.seed(&marker).await;
        let (store, signer) = (resumed.store_mut(), principal(1).1);
        store
            .propose(&offer, refused, &input, &signer, UnixMillis(live), None)
            .await
            .unwrap();
        resumed.shutdown().await.unwrap();
        let mut resumed = f.session().await;
        assert_eq!(resumed.store().book().pending_proposal(), Some(id));
        let facts = crate::engine::Session::Grant(&mut resumed)
            .recover(&mut stored.reopen().await.unwrap())
            .await
            .unwrap();
        assert_eq!(facts.terminal, crate::execution::Terminal::Rejected);
        assert!(resumed.store().book().pending_proposal().is_none());
        resumed.shutdown().await.unwrap();
        assert!(f.calls.load(Ordering::SeqCst) <= 1);
    }
}

#[tokio::test]
async fn remote_grant_session_authenticates_an_independent_client_transport() {
    use hellas_wire::Dispatcher;
    let f = Fixture::new().await;
    let provider = connections::Pair::endpoint(2, true).await;
    let client = connections::Pair::endpoint(9, false).await;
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
        options.target.offer().grant.clone(),
        provider
            .addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect(),
    );
    let mut session = GrantSession::open(options, GrantTransport::Remote(client.clone()))
        .await
        .unwrap();
    let result = f.run(&mut session).await.unwrap();
    assert_eq!(result.events.len(), 2);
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
        assert_eq!(f.run(&mut session).await.unwrap().events.len(), 2);
    }
    assert_eq!(f.calls.load(Ordering::SeqCst), 3);
    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn recovered_metadata_is_bound_to_the_requested_job_channel_and_provider() {
    let f = Fixture::new().await;
    let mut session = f.session().await;
    let output = f.run(&mut session).await.unwrap();
    let channel = session.store().channel().id;
    let target = GrantTarget::from_offer(&f.options().target).unwrap();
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
async fn failed_open_never_discloses_standing_or_creates_a_client_journal() {
    use hellas_rpc::services::work::Open;
    for missing in [false, true] {
        let f = Fixture::new().await;
        let provider = connections::Pair::endpoint(2, true).await;
        let client = connections::Pair::endpoint(1, false).await;
        let endpoint = provider.clone();
        let (finished, client_finished) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            let transport = IrohTransport::new(connection);
            let inbound = transport.accept().await.unwrap().unwrap();
            assert_eq!(inbound.method_id, Open::METHOD_ID);
            let response =
                hellas_rpc::call::dispatch_unary_with_context::<IrohTransport, Open, _, _, _>(
                    inbound,
                    move |_, _| async move {
                        if missing {
                            Err(hellas_wire::WireStatus::new(
                                hellas_wire::WireCode::Unimplemented,
                                "Open unavailable",
                            ))
                        } else {
                            Ok(hellas_rpc::pb::execute::OpenResponse {
                                provider_genesis: provider_enrollment(3).canonical_bytes(),
                                proof: None,
                            })
                        }
                    },
                )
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
            options.target.offer().grant.clone(),
            provider
                .addr()
                .ip_addrs()
                .map(ToString::to_string)
                .collect(),
        );
        let path = options.journal_root.clone();
        let result = GrantSession::open(options, GrantTransport::Remote(client.clone())).await;
        if missing {
            assert_err!(result, GrantClientError::Client(hellas_client::ClientError::Wire { source, .. }) if source.code() == hellas_wire::WireCode::Unimplemented);
        } else {
            assert_err!(result, GrantClientError::Client(hellas_client::ClientError::Protocol(message)) if message.starts_with("provider genesis pin mismatch"));
        }
        assert!(!path.exists());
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

/// Open while the journal holds its first durable acknowledgement.
pub(crate) async fn delayed_open_keeps_response_arrival_clock(
    arm: impl FnOnce(&std::path::Path) -> hellas_authority::work_store::grant::CommitHook,
) {
    let f = Fixture::new().await;
    let _hook = arm(&f.options().journal_root);
    let mut session = f.session().await;
    assert!(session.now().0 >= session.standing_now().0 + 500);
    session.shutdown().await.unwrap();
}
