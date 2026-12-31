use super::*;
use hellas_admission::Revision;
use hellas_auth::authority::{CredentialSecret, GrantId};
use hellas_authority::model::grant::{admin::*, budget::*};
use hellas_authority::test_support::{Allowance, Capacity, Node, authority, ids};
use hellas_channel::test_support::{Rights, actors::*, context};
use hellas_private::StoreLocation;
use hellas_rpc::Assurance;
use hellas_sdk::daemon::{Core, testing::Daemon};
use hellas_sdk::daemon_config::{BackendKind, Document, Listener};
use hellas_sdk::{NodeIdentity, RootProver, grant_client::UnpinnedOffer};
use std::{
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ROOT_GRANT: GrantId = ids::ROOT_GRANT;
const ALLOWANCE: GrantId = GrantId([7; 16]);

struct UnusedRoot;
impl RootProver for UnusedRoot {
    fn prove_statement<'a>(&'a self, _: &'a [u8]) -> hellas_attestation::RootProofFuture<'a> {
        Box::pin(async { panic!("software enrollment was already signed") })
    }
    fn prove_open_binding<'a>(
        &'a self,
        _: hellas_auth::Digest,
    ) -> hellas_attestation::RootProofFuture<'a> {
        Box::pin(async { panic!("software Open signs with producer") })
    }
}

fn response_events(output_tokens: u64) -> String {
    use serde_json::json;
    let part = json!({"type":"output_text","text":"hello","annotations":[]});
    let msg = json!({"type":"message","id":"msg_1","status":"completed","role":"assistant","content":[part.clone()]});
    [
        json!({"type":"response.created","response":{"id":"resp_1","object":"response","status":"in_progress","model":"fixture","output":[]}}),
        json!({"type":"response.output_item.added","output_index":0,"item":{"type":"message","id":"msg_1","status":"in_progress","role":"assistant","content":[]}}),
        json!({"type":"response.content_part.added","item_id":"msg_1","output_index":0,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]}}),
        json!({"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":"hello"}),
        json!({"type":"response.output_text.done","item_id":"msg_1","output_index":0,"content_index":0,"text":"hello"}),
        json!({"type":"response.content_part.done","item_id":"msg_1","output_index":0,"content_index":0,"part":part}),
        json!({"type":"response.output_item.done","output_index":0,"item":msg.clone()}),
        json!({"type":"response.completed","response":{"id":"resp_1","object":"response","status":"completed","model":"fixture","output":[msg],"usage":{"input_tokens":3,"output_tokens":output_tokens,"total_tokens":3 + output_tokens}}}),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, mut e)| {
        e["sequence_number"] = i.into();
        format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap())
    })
    .collect()
}

#[derive(Clone, Default)]
struct HeldUpstream {
    started: Arc<tokio::sync::Notify>,
    dropped: Arc<tokio::sync::Notify>,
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

async fn tls_fixture(held: Option<HeldUpstream>) -> TlsFixture {
    let (ca, acceptor) = hellas_providers::test_support::private_ca_acceptor();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("https://localhost:{port}");
    let der = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        ca.as_ref().der(),
    );
    let roots = hellas_fetch::HttpTrustRoots::Certificates {
        der_base64: vec![der],
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let mut socket = acceptor.accept(socket).await.unwrap();
            let mut hdr = vec![];
            while !hdr.ends_with(b"\r\n\r\n") {
                assert!(hdr.len() < 16384);
                hdr.push(socket.read_u8().await.unwrap());
            }
            let hdr = String::from_utf8(hdr).unwrap().to_lowercase();
            assert!(hdr.starts_with("post /v1/responses "));
            assert!(hdr.contains("authorization: bearer fixture-secret\r\n"));
            let cl = hdr
                .lines()
                .find_map(|h| h.strip_prefix("content-length: "))
                .unwrap();
            let mut body = vec![0; cl.parse().unwrap()];
            socket.read_exact(&mut body).await.unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                (v["store"].as_bool(), v["max_output_tokens"].as_u64()),
                (Some(false), Some(8))
            );
            count.fetch_add(1, Ordering::SeqCst);
            if let Some(held) = &held {
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
                held.started.notify_one();
                let k = socket.read_u8().await.unwrap_err().kind();
                assert!(matches!(
                    k,
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ));
                held.dropped.notify_one();
                continue;
            }
            let body = response_events(2);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(head.as_bytes()).await.unwrap();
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

struct ShareFixture {
    _root: tempfile::TempDir,
    upstream: TlsFixture,
    provider: Daemon,
    gateway_core: Arc<Core>,
    gateway_ep: iroh::Endpoint,
    address: String,
    bearer: String,
    administrator: CredentialSecret,
    application: Arc<hellas_sdk::node_control::profile::ClientProfile>,
}

impl ShareFixture {
    async fn start(held: Option<HeldUpstream>) -> Self {
        use hellas_auth::authority::*;
        use hellas_authority::{grant_service::*, node::NodeCoordinator};
        use hellas_sdk::daemon_config::Backend as CfgBackend;
        let (root, now) = (
            tempfile::tempdir().unwrap(),
            hellas_channel::test_support::now(),
        );
        let pk = PROVIDER.node_key().to_secret_bytes();
        let pid = NodeIdentity::from_secret_bytes([5; 32], pk).unwrap();
        let prod = hellas_auth::ProducerSigningKey::from_secret_bytes([0x55; 32]).unwrap();
        let bundle = hellas_channel::test_support::enrollment(
            &prod,
            pid.node_key(),
            *pid.node_id().as_bytes(),
            [0x56; 32],
        );
        let fk = FRIEND.node_key().to_secret_bytes();
        let cid = NodeIdentity::from_secret_bytes([3; 32], fk).unwrap();
        let upstream = tls_fixture(held).await;
        let content = hellas_channel::test_support::channel::content_store(root.path()).await;
        content.finish_recovery().await.unwrap();
        let mut doc = share_document("fixture-secret", &upstream.origin, &upstream.roots).unwrap();
        // Another resource on the first one's upstream account.
        let mut second = doc.resources[0].clone();
        second.name = "responses-2".into();
        second.resource = ResourceId(hellas_auth::Digest::hash(b"r2"));
        doc.resources.push(second);
        let cfg = hellas_sdk::daemon::testing::configuration(&doc).await;
        let cred_cfg = hellas_providers::HttpCredentialConfig {
            origin: upstream.origin.clone(),
            trust_roots: Some(upstream.roots.clone()),
            header_name: "authorization".into(),
            source: hellas_providers::HttpSecretConfig::bearer("fixture-secret".into()),
        };
        let transport = hellas_providers::HttpProviderConfig {
            allowed_hosts: vec!["localhost".into()],
            silence_timeout_seconds: None,
            plain_http_hosts: vec![],
            allow_private_addresses: true,
            credentials: vec![cred_cfg],
        }
        .into_transport(context())
        .unwrap();
        let route =
            hellas_executor::BoundHttpRoute::new("openai", "fetch", Arc::new(transport)).unwrap();
        let mut allowance = Allowance::chat(ALLOWANCE, FRIEND);
        allowance.definition.policies = cfg.resources()[..1].to_vec();
        allowance.definition.max_job_millis = NonZeroU64::new(60_000).unwrap();
        let auth_dir = StoreLocation::for_test(root.path())
            .child("provider")
            .child("authority");
        let grant_spec = Rights::new(authority(), FRIEND)
            .allow(WORK_EXECUTE, allowance_resource(authority(), ALLOWANCE))
            .valid_from(now)
            .valid_until(UnixMillis(u64::MAX))
            .build();
        let world = Node::bootstrap(&auth_dir)
            .with_network(hellas_authority::model::grant::grant_network())
            .with_provider(bundle.clone())
            .with_now(now)
            .with_capacity(Capacity::new(1))
            .with_allowance(allowance)
            .with_grant(ids::FRIEND_GRANT, grant_spec)
            .build()
            .await;
        let (rs, fs) = (world.secret(ROOT), world.secret(FRIEND));
        let administrator = CredentialSecret::from_parts(rs.id(), *rs.expose_secret());
        let application = Arc::new(hellas_sdk::node_control::profile::ClientProfile {
            authority: authority(),
            authorization: ids::FRIEND_GRANT,
            credential: CredentialSecret::from_parts(fs.id(), *fs.expose_secret()),
            local: None,
        });
        let node = NodeCoordinator::new(world.store, context());
        hellas_authority::test_support::common_node::apply_configuration(&node, &cfg).await;
        let mut exec = hellas_executor::ExecutorSpawnConfig::new(
            Arc::new(pid.node_key().clone()),
            Some(route),
        );
        (exec.fetch_max_in_flight, exec.fetch_queue_capacity) = (2, 0);
        let spawned = hellas_executor::Executor::spawn_configured(exec, context())
            .await
            .unwrap();
        let two = std::num::NonZeroUsize::new(2).unwrap();
        let backend = hellas_sdk::BackendEntry {
            backend: hellas_sdk::Backend::fetch(
                spawned,
                cfg.resources()[0].invocation_policy.clone(),
            ),
            evaluator: None,
            max_in_flight: two,
        };
        let mut opts = runtime(root.path(), &pid, node, content, Some(Arc::new(UnusedRoot)));
        opts.endpoint = Some(local_endpoint(&pid).await);
        let provider = Daemon::open(opts, doc, [("openai".into(), backend)].into()).await;
        let admin = provider.administration().unwrap();
        let caller = hellas_authority::test_support::session(&admin.node(), &administrator).await;
        let cmd = WorkControlCommand::Offers { id: None };
        let WorkControlReply::Offers(mut offers) =
            admin.execute(&caller, ROOT_GRANT, cmd).await.unwrap()
        else {
            panic!("offers reply")
        };
        let ctrs = hellas_sdk::identity::assertion_counters(root.path());
        let anchor = hellas_sdk::client::ProviderTrustAnchor::new(
            bundle.content_id(),
            Assurance::ProducerSigned,
            Default::default(),
            ctrs,
        );
        let pinned = UnpinnedOffer::decode(&offers.remove(0).encode().unwrap(), now)
            .unwrap()
            .pin(&anchor)
            .unwrap();
        let node = admin.node();
        let perm =
            hellas_authority::operations::Operation::named(hellas_authority::node::GATEWAY_INVOKE)
                .unwrap()
                .permission(caller.authority(), None)
                .unwrap();
        let scope = GrantSpec {
            authority: caller.authority(),
            subject: caller.subject(),
            permissions: [perm].into(),
            issuance: None,
            delegation_depth: 0,
            not_before: now,
            expires: UnixMillis(now.0 + 60_000),
        };
        let grant = GrantId([0xa7; 16]);
        let issue = GrantCommand::Issue {
            authorization: ROOT_GRANT,
            id: grant,
            spec: scope.clone(),
        };
        node.grant(&caller, issue).await.unwrap();
        let (_, cred) = hellas_authority::test_support::credentials::issue_one(
            &node,
            &caller,
            ROOT_GRANT,
            scope,
            CredentialHolder::Bearer,
        )
        .await
        .unwrap();
        let access = hellas_sdk::gateway::GatewayAccess::new(node.clone(), grant, cred)
            .await
            .unwrap();
        let session = hellas_sdk::grant_client::GrantSessionOptions {
            control_timeout: std::time::Duration::from_millis(
                pinned.offer().grant.max_job_millis.get(),
            ),
            context: Arc::new(context()),
            target: pinned,
            principal: hellas_channel::test_support::subject_of(cid.node_key()),
            signer: Arc::new(cid.node_key().clone()),
            application: application.clone(),
            database: hellas_storage::home::HomeDatabase::at(&StoreLocation::for_test(
                &root.path().join("client"),
            )),
        };
        let gw_dir = root.path().join("gateway");
        let gw_content = hellas_channel::test_support::channel::content_store(&gw_dir).await;
        let gateway_ep = local_endpoint(&cid).await;
        let policy = session.target.offer().grant.policies[0].clone();
        let routes = hellas_sdk::grant_routes(&policy, "friend", None).unwrap();
        let tr = hellas_sdk::grant_client::GrantTransport::Remote(gateway_ep.clone());
        let target = hellas_sdk::Backend::grant(policy, session, tr);
        let l = Listener::Http {
            bind: "127.0.0.1:0".parse().unwrap(),
            zdr: true,
            require_auth: true,
        };
        let gk = BackendKind::Grant {
            access: None,
            resource: None,
            evaluator: None,
            assurance: Assurance::ProducerSigned,
            require_apple_app_id: None,
            require_apple_cdhash: None,
        };
        let gw_doc = Document {
            listeners: [("api".into(), l)].into(),
            routes,
            backends: [(
                "friend".into(),
                CfgBackend {
                    max_in_flight: two,
                    kind: gk,
                },
            )]
            .into(),
            ..Default::default()
        };
        let be = hellas_sdk::BackendEntry {
            backend: target,
            evaluator: None,
            max_in_flight: two,
        };
        let gw_opts = runtime(&gw_dir, &cid, node, gw_content, None);
        let gateway_core =
            Core::open_with_backends(gw_opts, gw_doc, [("friend".into(), be)].into())
                .await
                .unwrap();
        Self {
            address: gateway_core.http_addresses()["api"].to_string(),
            bearer: access.bearer(),
            _root: root,
            upstream,
            provider,
            gateway_core,
            gateway_ep,
            administrator,
            application,
        }
    }

    fn request(&self) -> reqwest::RequestBuilder {
        reqwest::Client::new()
            .post(format!("http://{}/v1/responses", self.address))
            .bearer_auth(&self.bearer)
            .json(&serde_json::json!({"model":"fixture","input":"private-gate-input","max_output_tokens":8}))
    }

    async fn shutdown(self) {
        self.gateway_core.shutdown().await.unwrap();
        self.gateway_ep.close().await;
        self.provider.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn controlled_gateway_projects_the_shared_tls_response() {
    let fx = ShareFixture::start(None).await;
    let before = fx.upstream.calls.load(Ordering::SeqCst);
    let resp = fx.request().send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let value: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        (&value["output"][0]["content"][0]["text"], &value["status"]),
        (&serde_json::json!("hello"), &serde_json::json!("completed"))
    );
    assert_eq!(fx.upstream.calls.load(Ordering::SeqCst) - before, 1);
    check_overlap_and_legacy_grant(&fx).await;
    fx.shutdown().await;
}

async fn check_overlap_and_legacy_grant(fx: &ShareFixture) {
    use hellas_auth::authority::{GrantCommand::*, *};
    use hellas_authority::grant_service::{WORK_EXECUTE, allowance_resource};
    use hellas_authority::model::grant::admin::{WorkControlCommand, WorkControlReply};
    use hellas_sdk::node_control::{NodeControl, admin::work, connect_tls, profile};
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
    let share = |res: &[&str], daily: u64| {
        let daily = NonZeroU64::new(daily).unwrap();
        let q = Some(crate::MeteredQuota {
            requests_per_day: daily,
            input_tokens_per_day: daily,
            cached_input_tokens_per_day: daily,
            cache_write_tokens_per_day: daily,
        });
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
    let one = share(&["responses"], 100).await.unwrap();
    let inspect = WorkControlCommand::InspectBudget {
        node: one.bundle.offers[0].offer().grant.budget,
    };
    let budget = async || match work(&conn.0, ROOT_GRANT, &inspect).await.unwrap() {
        WorkControlReply::Budget { definition, .. } => definition,
        _ => panic!("budget reply"),
    };
    let before = budget().await;
    let two = share(&["responses-2"], 5).await.unwrap();
    assert_eq!(budget().await, before);
    assert!(share(&["responses", "responses-2"], 1).await.is_err());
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
    let e = share(&["responses-2"], 1).await.err().unwrap().to_string();
    assert!(e.contains("permanently revoked") && e.contains("do not revoke"));
}

#[tokio::test]
async fn credential_revocation_closes_the_real_upstream_tls_body() {
    let held = HeldUpstream::default();
    let fx = ShareFixture::start(Some(held.clone())).await;
    let pending = tokio::spawn(fx.request().send());
    held.started.notified().await;
    let node = fx.provider.administration().unwrap().node();
    let caller = hellas_authority::test_support::session(&node, &fx.administrator).await;
    node.revoke_credential(
        &caller,
        ROOT_GRANT,
        fx.application.credential.id(),
        Revision(1),
    )
    .await
    .unwrap();
    held.dropped.notified().await;
    let resp = pending.await.unwrap().unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    fx.shutdown().await;
}

#[test]
fn a_shared_document_redacts_its_key_from_the_echo() {
    let doc = share_document(
        "fixture",
        "https://api.openai.com",
        &hellas_fetch::HttpTrustRoots::WebPki,
    )
    .unwrap();
    let (echo, secrets) = doc.redacted();
    assert_eq!(
        (secrets.0["openai"]["0"].as_str(), doc.resources.len()),
        ("fixture", 1)
    );
    let BackendKind::Fetch {
        upstream: Upstream::Http { credentials, .. },
        ..
    } = &echo.backends["openai"].kind
    else {
        panic!()
    };
    assert!(credentials[0].source.secret.is_none());
    echo.validate().unwrap();
}

fn share_document(
    key: &str,
    origin: &str,
    roots: &hellas_fetch::HttpTrustRoots,
) -> anyhow::Result<Document> {
    use hellas_auth::authority::ResourceId;
    use hellas_sdk::daemon_config::{Credential, ResourceKind};
    let account = ResourceId(hellas_auth::Digest::hash(b"test account"));
    let mut doc = Document {
        machine: Some(unlimited()),
        budgets: vec![(account, unlimited())],
        ..Default::default()
    };
    let mut op = hellas_fetch::resource::Operation::profiled(
        "/v1/responses",
        hellas_fetch::profile::Profile::OpenaiResponsesV1 {
            max_output_tokens: 8,
        },
        16 * 1024,
    );
    op.replace = vec!["authorization".into()];
    op.models = Some(vec!["fixture".into()].into());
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
        &mut doc,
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
                    operations: vec![op],
                },
            },
            config_change: Default::default(),
            rates: Some(vec![
                hellas_admission::UnitPrice {
                    meter: Meter::Requests,
                    usd_micros: 2,
                    units: NonZeroU64::MIN,
                },
                hellas_admission::UnitPrice {
                    meter: Meter::OutputTokens,
                    usd_micros: 3,
                    units: NonZeroU64::new(4).unwrap(),
                },
            ]),
            max_job_millis: NonZeroU64::new(60_000).unwrap(),
        },
    )?;
    Ok(doc)
}

async fn local_endpoint(id: &NodeIdentity) -> iroh::Endpoint {
    iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(id.transport_key())
        .bind()
        .await
        .unwrap()
}

fn runtime(
    root: &std::path::Path,
    id: &NodeIdentity,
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
        database: hellas_storage::home::HomeDatabase::at(&home),
        signer: Arc::new(id.node_key().clone()),
        transport: id.transport_key(),
        settlement: hellas_kernel::Secp256k1Signer::from_secret_scalar(id.node_secret_bytes())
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
