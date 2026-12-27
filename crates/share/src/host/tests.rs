use super::*;
use hellas_authority::model::grant::budget::*;
use hellas_private::StoreLocation;
use hellas_rpc::Assurance;
use hellas_rpc::ProviderEnrollmentBundle;
use hellas_sdk::daemon::{Core, testing::Daemon};
use hellas_sdk::daemon_config::{BackendKind, Document, Listener};
use hellas_sdk::{
    FetchRoute, FetchRouteRegistry, NodeIdentity, RootProver, grant_client::UnpinnedOffer,
};
use std::sync::Arc;
use std::{
    num::NonZeroU64,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct UnusedRoot;
impl RootProver for UnusedRoot {
    fn prove_statement<'a>(&'a self, _: &'a [u8]) -> hellas_attestation::RootProofFuture<'a> {
        Box::pin(async move { panic!("software enrollment was already signed") })
    }
    fn prove_open_binding<'a>(
        &'a self,
        _: hellas_auth::Digest,
    ) -> hellas_attestation::RootProofFuture<'a> {
        Box::pin(async move { panic!("software Open must sign with the producer, not the root") })
    }
}

fn response_events(output_tokens: u64) -> String {
    use serde_json::json;
    let part = json!({"type":"output_text","text":"hello","annotations":[]});
    let message = json!({"type":"message","id":"msg_1","status":"completed","role":"assistant","content":[part.clone()]});
    [
        json!({"type":"response.created","response":{"id":"resp_1","object":"response","status":"in_progress","model":"fixture","output":[]}}),
        json!({"type":"response.output_item.added","output_index":0,"item":{"type":"message","id":"msg_1","status":"in_progress","role":"assistant","content":[]}}),
        json!({"type":"response.content_part.added","item_id":"msg_1","output_index":0,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]}}),
        json!({"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":"hello"}),
        json!({"type":"response.output_text.done","item_id":"msg_1","output_index":0,"content_index":0,"text":"hello"}),
        json!({"type":"response.content_part.done","item_id":"msg_1","output_index":0,"content_index":0,"part":part}),
        json!({"type":"response.output_item.done","output_index":0,"item":message.clone()}),
        json!({"type":"response.completed","response":{"id":"resp_1","object":"response","status":"completed","model":"fixture","output":[message],"usage":{"input_tokens":3,"output_tokens":output_tokens,"total_tokens":3 + output_tokens}}}),
    ].into_iter().enumerate().map(|(i, mut event)| { event["sequence_number"] = i.into(); format!("event: {}\ndata: {event}\n\n", event["type"].as_str().unwrap()) }).collect()
}

#[derive(Clone, Default)]
struct HeldUpstream {
    started: Arc<tokio::sync::Notify>,
    dropped: Arc<tokio::sync::Notify>,
}
#[derive(Default)]
enum UpstreamMode {
    #[default]
    Complete,
    Held(HeldUpstream),
}
struct TlsFixture {
    origin: String,
    roots: hellas_fetch::HttpTrustRoots,
    calls: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for TlsFixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn tls_fixture(mode: UpstreamMode) -> TlsFixture {
    let (ca, acceptor) = hellas_providers::test_support::private_ca_acceptor();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let roots = hellas_fetch::HttpTrustRoots::Certificates {
        der_base64: vec![base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            ca.as_ref().der(),
        )],
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let mut socket = acceptor.accept(socket).await.unwrap();
            let mut headers = vec![];
            while !headers.ends_with(b"\r\n\r\n") {
                assert!(headers.len() < 16384);
                headers.push(socket.read_u8().await.unwrap());
            }
            let headers = String::from_utf8(headers).unwrap().to_lowercase();
            assert!(headers.starts_with("post /v1/responses "));
            assert!(headers.contains("authorization: bearer fixture-secret\r\n"));
            let length: usize = headers
                .lines()
                .find_map(|h| h.strip_prefix("content-length: "))
                .unwrap()
                .parse()
                .unwrap();
            assert!(length < 16384);
            let mut body = vec![0; length];
            socket.read_exact(&mut body).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["store"], false);
            assert!(body.get("stream").is_none_or(serde_json::Value::is_boolean));
            assert_eq!(body["max_output_tokens"], 8);
            count.fetch_add(1, Ordering::SeqCst);
            if let UpstreamMode::Held(held) = &mode {
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
                held.started.notify_one();
                assert!(
                    matches!(
                        socket.read_u8().await.unwrap_err().kind(),
                        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                    ),
                    "cancelled upstream must close the TLS body"
                );
                held.dropped.notify_one();
                continue;
            }
            let body = response_events(2);
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            socket.shutdown().await.unwrap();
        }
    });
    TlsFixture {
        origin,
        roots,
        calls,
        task,
    }
}

use hellas_admission::Revision;
use hellas_auth::authority::{CredentialSecret, GrantId};
use hellas_authority::model::grant::admin::{WorkControlCommand, WorkControlReply};
use {
    hellas_authority::test_support::Allowance, hellas_authority::test_support::Capacity,
    hellas_authority::test_support::Node, hellas_authority::test_support::authority,
    hellas_authority::test_support::ids, hellas_channel::test_support::Rights,
    hellas_channel::test_support::actors::FRIEND, hellas_channel::test_support::actors::PROVIDER,
    hellas_channel::test_support::actors::ROOT, hellas_channel::test_support::context,
};
const ROOT_GRANT: GrantId = ids::ROOT_GRANT;
const ALLOWANCE: GrantId = GrantId([7; 16]);

#[derive(Default)]
struct ShareFixtureBuilder {
    upstream: UpstreamMode,
}
struct ShareFixture {
    _root: tempfile::TempDir,
    upstream: TlsFixture,
    provider: Daemon,
    gateway: ControlledGateway,
    administrator: CredentialSecret,
    application: Arc<hellas_sdk::node_control::profile::ClientProfile>,
}
impl ShareFixtureBuilder {
    fn with_held_upstream(mut self, held: HeldUpstream) -> Self {
        self.upstream = UpstreamMode::Held(held);
        self
    }
    async fn start(self) -> ShareFixture {
        let root = tempfile::tempdir().unwrap();
        let provider_identity =
            NodeIdentity::from_secret_bytes([5; 32], PROVIDER.node_key().to_secret_bytes())
                .unwrap();
        let provider_bundle = software_enrollment(&provider_identity);
        let client_identity =
            NodeIdentity::from_secret_bytes([3; 32], FRIEND.node_key().to_secret_bytes()).unwrap();
        let upstream = tls_fixture(self.upstream).await;
        let content = hellas_channel::test_support::channel::content_store(root.path()).await;
        content.finish_recovery().await.unwrap();
        let mut document =
            share_document("fixture-secret", &upstream.origin, &upstream.roots).unwrap();
        let mut second = document.resources[0].clone();
        second.name = "responses-2".into();
        second.resource = hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"r2"));
        second.account = hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"a2"));
        document.budgets.push((second.account, unlimited()));
        document.resources.push(second);
        let configuration = hellas_sdk::daemon::testing::configuration(&document).await;
        let mut routes = FetchRouteRegistry::new();
        let entry = hellas_providers::HttpProviderConfig {
            allowed_hosts: vec!["localhost".into()],
            silence_timeout_seconds: None,
            plain_http_hosts: vec![],
            allow_private_addresses: true,
            credentials: vec![hellas_providers::HttpCredentialConfig {
                origin: upstream.origin.clone(),
                trust_roots: Some(upstream.roots.clone()),
                header_name: "authorization".into(),
                source: hellas_providers::HttpSecretConfig::bearer("fixture-secret".into()),
            }],
        }
        .into_entry(context())
        .unwrap();
        routes
            .register(FetchRoute::new("openai", "fetch"), entry)
            .unwrap();
        let now = hellas_channel::test_support::now();
        let mut allowance = Allowance::chat(ALLOWANCE, FRIEND);
        allowance.definition.policies = configuration.resources()[..1].to_vec();
        allowance.definition.max_job_millis = NonZeroU64::new(60_000).unwrap();
        let location = StoreLocation::for_test(root.path());
        let world = Node::bootstrap(&location.child("provider").child("authority"))
            .with_network(hellas_authority::model::grant::grant_network())
            .with_provider(provider_bundle.clone())
            .with_now(now)
            .with_capacity(Capacity::new(1))
            .with_allowance(allowance)
            .with_grant(
                ids::FRIEND_GRANT,
                Rights::new(authority(), FRIEND)
                    .allow(
                        hellas_authority::grant_service::WORK_EXECUTE,
                        hellas_authority::grant_service::allowance_resource(authority(), ALLOWANCE),
                    )
                    .valid_from(now)
                    .valid_until(hellas_auth::authority::UnixMillis(u64::MAX))
                    .build(),
            )
            .build()
            .await;
        let root_secret = world.secret(ROOT);
        let secret = CredentialSecret::from_parts(root_secret.id(), *root_secret.expose_secret());
        let app_secret = world.secret(FRIEND);
        let application = Arc::new(hellas_sdk::node_control::profile::ClientProfile {
            authority: authority(),
            authorization: ids::FRIEND_GRANT,
            credential: CredentialSecret::from_parts(app_secret.id(), *app_secret.expose_secret()),
            local: None,
        });
        let node = hellas_authority::node::NodeCoordinator::new(world.store, context());
        hellas_authority::test_support::common_node::apply_configuration(&node, &configuration)
            .await;
        let mut executor = hellas_executor::ExecutorSpawnConfig::new(
            Arc::new(provider_identity.node_key().clone()),
            routes,
        );
        executor.fetch_max_in_flight = 2;
        executor.fetch_queue_capacity = 0;
        let backend = hellas_sdk::BackendEntry {
            backend: hellas_sdk::Backend::fetch(
                hellas_executor::Executor::spawn_configured(executor, context())
                    .await
                    .unwrap(),
                configuration.resources()[0].invocation_policy.clone(),
            ),
            evaluator: None,
            max_in_flight: std::num::NonZeroUsize::new(2).unwrap(),
        };
        let mut options = runtime(
            root.path(),
            &provider_identity,
            node,
            content,
            Some(Arc::new(UnusedRoot)),
        );
        options.endpoint = Some(local_endpoint(&provider_identity).await);
        let provider = Daemon::open(options, document, [("openai".into(), backend)].into()).await;
        let caller = hellas_authority::test_support::session(
            &provider.administration().unwrap().node(),
            &secret,
        )
        .await;
        let authorization = ROOT_GRANT;
        let admin = provider.administration().unwrap();
        let WorkControlReply::Offers(mut offers) = provider
            .administration()
            .unwrap()
            .execute(
                &caller,
                authorization,
                WorkControlCommand::Offers { id: None },
            )
            .await
            .unwrap()
        else {
            panic!("offers reply")
        };
        let offer = offers.remove(0);
        let pinned = UnpinnedOffer::decode(
            &offer.encode().unwrap(),
            hellas_channel::test_support::now(),
        )
        .unwrap()
        .pin(&hellas_sdk::client::ProviderTrustAnchor::new(
            provider_bundle.content_id(),
            Assurance::ProducerSigned,
            Default::default(),
            hellas_sdk::identity::assertion_counters(root.path()),
        ))
        .unwrap();
        let access = {
            use hellas_auth::authority::{GrantSpec, UnixMillis};
            let node = admin.node();
            let scope = GrantSpec {
                authority: caller.authority(),
                subject: caller.subject(),
                permissions: [hellas_authority::operations::Operation::named(
                    hellas_authority::node::GATEWAY_INVOKE,
                )
                .unwrap()
                .permission(caller.authority(), None)
                .unwrap()]
                .into(),
                issuance: None,
                delegation_depth: 0,
                not_before: hellas_channel::test_support::now(),
                expires: UnixMillis(hellas_channel::test_support::now().0 + 60_000),
            };
            let grant = hellas_auth::authority::GrantId([0xa7; 16]);
            node.grant(
                &caller,
                hellas_auth::authority::GrantCommand::Issue {
                    authorization,
                    id: grant,
                    spec: scope.clone(),
                },
            )
            .await
            .unwrap();
            let (_, credential) = hellas_authority::test_support::credentials::issue_one(
                &node,
                &caller,
                authorization,
                scope,
                hellas_auth::authority::CredentialHolder::Bearer,
            )
            .await
            .unwrap();
            hellas_sdk::gateway::GatewayAccess::new(node, grant, credential)
                .await
                .unwrap()
        };
        let other_location = StoreLocation::for_test(&root.path().join("client"));
        let gateway = controlled_gateway(
            access,
            hellas_sdk::grant_client::GrantSessionOptions {
                control_timeout: std::time::Duration::from_millis(
                    pinned.offer().grant.max_job_millis.get(),
                ),
                context: std::sync::Arc::new(context()),
                target: pinned,
                principal: hellas_channel::test_support::subject_of(client_identity.node_key()),
                signer: Arc::new(client_identity.node_key().clone()),
                application: application.clone(),
                journal_root: other_location,
            },
            &client_identity,
            root.path(),
            admin.node(),
        )
        .await;
        ShareFixture {
            _root: root,
            upstream,
            provider,
            gateway,
            administrator: secret,
            application,
        }
    }
}
impl ShareFixture {
    fn request(&self) -> reqwest::RequestBuilder {
        reqwest::Client::new().post(format!("http://{}/v1/responses", self.gateway.address()))
            .bearer_auth(self.gateway.bearer())
            .json(&serde_json::json!({"model":"fixture","input":"private-gate-input","max_output_tokens":8}))
    }
    async fn revoke_application(&self) {
        let node = self.provider.administration().unwrap().node();
        let caller = hellas_authority::test_support::session(&node, &self.administrator).await;
        node.revoke_credential(
            &caller,
            ROOT_GRANT,
            self.application.credential.id(),
            Revision(1),
        )
        .await
        .unwrap();
    }
    async fn shutdown(self) {
        self.gateway.shutdown().await.unwrap();
        self.provider.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn controlled_gateway_projects_the_shared_tls_response() {
    let fixture = ShareFixtureBuilder::default().start().await;
    let before = fixture.upstream.calls.load(Ordering::SeqCst);
    let response = fixture.request().send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let value: serde_json::Value = response.json().await.unwrap();
    assert_eq!(value["output"][0]["content"][0]["text"], "hello");
    assert_eq!(value["status"], "completed");
    assert_eq!(fixture.upstream.calls.load(Ordering::SeqCst) - before, 1);
    check_overlap_and_legacy_grant(&fixture).await;
    fixture.shutdown().await;
}

async fn check_overlap_and_legacy_grant(fx: &ShareFixture) {
    use hellas_auth::authority::{GrantCommand::*, *};
    use hellas_authority::grant_service::{WORK_EXECUTE, allowance_resource};
    use hellas_sdk::node_control::{NodeControl, connect_tls, profile};
    let now = hellas_channel::test_support::now();
    let node = fx.provider.core.node().clone();
    let svc = NodeControl::new(node.clone())
        .with_core(fx.provider.core.clone())
        .unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let der = cert.cert.der().clone();
    let srv = profile::server_tls(der.clone(), key).unwrap();
    let (trust, nm) = profile::local_trust(der, "localhost".into()).unwrap();
    let (near, far) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move { svc.serve_tls(far, srv).await });
    let pk = ROOT.passkey();
    let sk = hellas_authority::node::SessionKey::Passkey(&pk);
    let conn = connect_tls(near, trust, nm, authority(), &fx.administrator, sk)
        .await
        .unwrap();
    let CredentialHolder::Node(holder) = FRIEND.holder() else {
        panic!()
    };
    let sig = FRIEND.assert(ContactCard::digest(FRIEND.principal(), "friend"));
    let card = ContactCard::new(FRIEND.principal(), "friend".into(), sig).unwrap();
    let n1 = NonZeroU64::MIN;
    let q = Some(crate::MeteredQuota {
        requests_per_day: n1,
        input_tokens_per_day: n1,
        cached_input_tokens_per_day: n1,
        cache_write_tokens_per_day: n1,
    });
    let share = |res: &[&str]| {
        let mk = |n: &&str| crate::ResourceGrant {
            name: Some((*n).into()),
            limits: vec![],
            quota: q,
            max_in_flight: std::num::NonZeroU16::MIN,
            max_job: None,
        };
        let fg = crate::FriendGrant {
            contact: hellas_sdk::contact::Contact {
                card: card.clone(),
                holder,
            },
            resources: res.iter().map(mk).collect(),
            allow_any_program: false,
            lifetime: std::time::Duration::from_secs(3600),
            label: None,
        };
        crate::prepare_grant(&conn.0, ROOT_GRANT, 1, now, fg)
    };
    let (_one, two) = (
        share(&["responses"]).await.unwrap(),
        share(&["responses-2"]).await.unwrap(),
    );
    assert!(share(&["responses", "responses-2"]).await.is_err());
    let caller = hellas_authority::test_support::session(&node, &fx.administrator).await;
    let id = two.bundle.authorization;
    let qg = InspectionQuery::Grant { id };
    let InspectionRecords::Grants { records: r, .. } =
        node.inspect(&caller, ROOT_GRANT, qg).await.unwrap().records
    else {
        panic!()
    };
    let rev = Revoke {
        authorization: ROOT_GRANT,
        id,
        expected: r[0].revision(),
    };
    node.grant(&caller, rev).await.unwrap();
    let res = allowance_resource(authority(), two.bundle.offers[0].offer().grant.id);
    let spec = Rights::new(authority(), FRIEND)
        .allow(WORK_EXECUTE, res)
        .valid_from(now)
        .valid_until(UnixMillis(now.0 + 3_600_000))
        .build();
    let cmd = Issue {
        authorization: ROOT_GRANT,
        id: GrantId([0xff; 16]),
        spec,
    };
    node.grant(&caller, cmd).await.unwrap();
    let e = share(&["responses-2"]).await.err().unwrap().to_string();
    assert!(e.contains("permanently revoked") && e.contains("do not revoke"));
}

#[tokio::test]
async fn credential_revocation_closes_the_real_upstream_tls_body() {
    futures::future::join_all((0..16).map(|_| revoke_held_upstream())).await;
}

async fn revoke_held_upstream() {
    let held = HeldUpstream::default();
    let fixture = ShareFixtureBuilder::default()
        .with_held_upstream(held.clone())
        .start()
        .await;
    let pending = tokio::spawn(fixture.request().send());
    held.started.notified().await;
    fixture.revoke_application().await;
    held.dropped.notified().await;
    let response = pending.await.unwrap().unwrap();
    // Revocation reaches the client as a typed refusal after the upstream closes.
    let status = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    fixture.shutdown().await;
}

/// The provider's self-attested enrollment: a software root, distinct from
/// its node and transport keys, endorses both.
fn software_enrollment(identity: &NodeIdentity) -> ProviderEnrollmentBundle {
    hellas_channel::test_support::enrollment(
        &hellas_auth::ProducerSigningKey::from_secret_bytes([0x55; 32]).unwrap(),
        identity.node_key(),
        *identity.node_id().as_bytes(),
        [0x56; 32],
    )
}

fn share_document(
    key: &str,
    origin: &str,
    roots: &hellas_fetch::HttpTrustRoots,
) -> anyhow::Result<Document> {
    use hellas_auth::authority::ResourceId;
    use hellas_sdk::daemon_config::{Credential, ResourceKind};
    let account = ResourceId(hellas_auth::Digest::hash(b"test account"));
    let mut document = Document {
        machine: Some(unlimited()),
        budgets: vec![(account, unlimited())],
        ..Default::default()
    };
    let mut operation = hellas_fetch::resource::Operation::profiled(
        "/v1/responses",
        hellas_fetch::profile::Profile::OpenaiResponsesV1 {
            max_output_tokens: 8,
        },
        16 * 1024,
    );
    operation.replace = vec!["authorization".into()];
    operation.models = Some(vec!["fixture".into()].into());
    SharedUpstream {
        service: "openai".into(),
        method: "fetch".into(),
        upstream: Upstream::Http {
            allowed_hosts: vec!["localhost".into()],
            silence_timeout_seconds: None,
            plain_http_hosts: vec![],
            allow_private_addresses: true,
            credentials: vec![Credential {
                trust_roots: roots.clone(),
                origin: origin.into(),
                header_name: "authorization".into(),
                source: hellas_providers::HttpSecretConfig::bearer(key.into()),
            }],
            resource: None,
        },
        max_in_flight: 2.try_into()?,
    }
    .configure(
        &mut document,
        Resource {
            name: "responses".into(),
            backend: "openai".into(),
            resource: ResourceId(hellas_auth::Digest::hash(b"test resource")),
            account,
            kind: ResourceKind::Http {
                http: hellas_fetch::HttpResource {
                    origin: origin.into(),
                    tls: Some(hellas_fetch::HttpTls {
                        roots: roots.clone(),
                        spki_sha256: vec![],
                    }),
                    operations: vec![operation],
                },
            },
            config_change: Default::default(),
            rates: pricing().rates,
            max_job_millis: NonZeroU64::new(60_000).unwrap(),
        },
    )?;
    Ok(document)
}
#[test]
fn a_shared_document_redacts_its_key_from_the_echo() {
    let document = share_document(
        "fixture",
        "https://api.openai.com",
        &hellas_fetch::HttpTrustRoots::WebPki,
    )
    .unwrap();
    let (echo, secrets) = document.redacted();
    assert_eq!(secrets.0["openai"]["0"], "fixture");
    assert_eq!(document.resources.len(), 1);
    let BackendKind::Fetch {
        upstream: Upstream::Http { credentials, .. },
        ..
    } = &echo.backends["openai"].kind
    else {
        panic!("HTTP fetch backend")
    };
    assert!(credentials[0].source.secret.is_none());
    echo.validate().unwrap();
}

fn pricing() -> hellas_admission::Pricing {
    use hellas_admission::Revision;
    use hellas_admission::{Pricing, UnitPrice};
    Pricing {
        revision: Revision(1),
        rates: Some(vec![
            UnitPrice {
                meter: Meter::Requests,
                usd_micros: 2,
                units: NonZeroU64::new(1).unwrap(),
            },
            UnitPrice {
                meter: Meter::OutputTokens,
                usd_micros: 3,
                units: NonZeroU64::new(4).unwrap(),
            },
        ]),
    }
}

async fn local_endpoint(identity: &NodeIdentity) -> iroh::Endpoint {
    iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(identity.transport_key())
        .bind()
        .await
        .unwrap()
}

struct ControlledGateway {
    core: Arc<Core>,
    endpoint: iroh::Endpoint,
    address: String,
    bearer: String,
}
async fn controlled_gateway(
    access: hellas_sdk::gateway::GatewayAccess,
    session: hellas_sdk::grant_client::GrantSessionOptions,
    identity: &NodeIdentity,
    root: &std::path::Path,
    node: hellas_authority::node::NodeCoordinator,
) -> ControlledGateway {
    let content = hellas_channel::test_support::channel::content_store(&root.join("gateway")).await;
    let endpoint = local_endpoint(identity).await;
    let routes =
        hellas_sdk::grant_routes(&session.target.offer().grant.policies[0], "friend", None)
            .unwrap();
    let target = hellas_sdk::Backend::grant(
        session.target.offer().grant.policies[0].clone(),
        session,
        hellas_sdk::grant_client::GrantTransport::Remote(endpoint.clone()),
    );
    let document = Document {
        listeners: [(
            "api".into(),
            Listener::Http {
                bind: "127.0.0.1:0".parse().unwrap(),
                zdr: true,
                require_auth: true,
            },
        )]
        .into(),
        routes,
        backends: [(
            "friend".into(),
            hellas_sdk::daemon_config::Backend {
                max_in_flight: std::num::NonZeroUsize::new(2).unwrap(),
                kind: BackendKind::Grant {
                    access: None,
                    resource: None,
                    evaluator: None,
                    assurance: Assurance::ProducerSigned,
                    require_apple_app_id: None,
                    require_apple_cdhash: None,
                },
            },
        )]
        .into(),
        ..Default::default()
    };
    let core = Core::open_with_backends(
        runtime(&root.join("gateway"), identity, node, content, None),
        document,
        [(
            "friend".into(),
            hellas_sdk::BackendEntry {
                backend: target,
                evaluator: None,
                max_in_flight: std::num::NonZeroUsize::new(2).unwrap(),
            },
        )]
        .into(),
    )
    .await
    .unwrap();
    ControlledGateway {
        address: core.http_addresses()["api"].to_string(),
        bearer: access.bearer(),
        core,
        endpoint,
    }
}
impl ControlledGateway {
    fn address(&self) -> &str {
        &self.address
    }
    fn bearer(&self) -> &str {
        &self.bearer
    }
    async fn shutdown(self) -> Result<(), hellas_sdk::daemon::Error> {
        let result = self.core.shutdown().await;
        self.endpoint.close().await;
        result
    }
}
fn runtime(
    root: &std::path::Path,
    identity: &NodeIdentity,
    node: hellas_authority::node::NodeCoordinator,
    content: hellas_store::content::DiskStore,
    prover: Option<Arc<dyn hellas_attestation::RootProver>>,
) -> hellas_sdk::daemon::Options {
    let home = StoreLocation::for_test(root);
    hellas_sdk::daemon::Options {
        discovery: false,
        endpoint: None,
        remote_control: Default::default(),
        request_timeouts: Default::default(),
        context: context(),
        prover,
        chain: hellas_chain::chain_dir::ChainDir::open(
            &home,
            &hellas_chain::genesis::ChainProfile::known(hellas_chain::genesis::Chain::Devnet),
        )
        .unwrap(),
        home,
        signer: Arc::new(identity.node_key().clone()),
        transport: identity.transport_key(),
        settlement: hellas_kernel::Secp256k1Signer::from_secret_scalar(
            identity.node_secret_bytes(),
        )
        .unwrap(),
        owner: None,
        node,
        content,
    }
}

fn unlimited() -> hellas_authority::model::grant::configuration::ConfiguredBudget {
    hellas_authority::model::grant::configuration::ConfiguredBudget {
        max_in_flight: std::num::NonZeroU16::new(256).unwrap(),
        limits: vec![],
    }
}
