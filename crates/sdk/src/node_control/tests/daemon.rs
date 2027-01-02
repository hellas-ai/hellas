use super::*;
use crate::{
    daemon::{Core, Options},
    daemon_config::{Document, Listener},
};
use futures::StreamExt;
use hellas_private::StoreLocation;

async fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let now = UnixMillis(1000);
    let extra: Vec<_> = hellas_authority::operations::OPERATIONS
        .iter()
        .filter(|op| !matches!(op.scope, hellas_authority::operations::Scope::Allowance))
        .map(|op| (op.name, op.permission(authority(), None).unwrap().resource))
        .collect();
    let scope = hellas_authority::test_support::common_node::admin_spec(
        authority(),
        ROOT.principal(),
        &extra,
        (now, UnixMillis(u64::MAX)),
        (u64::MAX, MAX_DELEGATION_DEPTH),
        &[],
    );
    let (store, secret) = NodeStore::bootstrap(
        hellas_authority::test_support::lease(directory.path()),
        hellas_channel::test_support::network(),
        ROOT_GRANT,
        hellas_authority::test_support::common_node::approval(
            Ownership::Bootstrap {
                root: ROOT_GRANT,
                target: None,
            },
            scope,
        ),
        None,
        now,
    )
    .await
    .unwrap();
    let node = NodeCoordinator::new(store, hellas_channel::test_support::context());
    let content = hellas_authority::test_support::content_store(directory.path()).await;
    let service = NodeControl::new(node.clone())
        .with_content_store(content.clone())
        .with_remote_admission(
            RemoteControlAdmission::new(vec![SecretKey::from_bytes(&[62; 32]).public()]).unwrap(),
        );
    Fixture {
        directory,
        content,
        node,
        service,
        secret,
    }
}

fn options(f: &Fixture) -> Options {
    let home = StoreLocation::for_test(&f.directory.path().join("runtime"));
    Options {
        discovery: false,
        endpoint: None,
        remote_control: Default::default(),
        request_timeouts: Default::default(),
        context: hellas_channel::test_support::context(),
        prover: None,
        chain: crate::test_support::chain_dir(
            home.as_ref(),
            hellas_channel::test_support::network(),
        ),
        database: hellas_storage::home::HomeDatabase::at(&home),
        signer: Arc::new(ROOT.node_key()),
        transport: SecretKey::from_bytes(&[63; 32]),
        settlement: hellas_kernel::Secp256k1Signer::from_secret_scalar([64; 32]).unwrap(),
        owner: Some(Arc::new(ROOT.passkey())),
        node: f.node.clone(),
        content: f.content.clone(),
    }
}

async fn access(f: &Fixture) -> hellas_gateway::GatewayAccess {
    let caller = hellas_authority::test_support::session(&f.node, &f.secret).await;
    let scope = hellas_channel::test_support::Rights::new(authority(), ROOT)
        .allow(
            hellas_authority::node::GATEWAY_INVOKE,
            host_resource(authority()),
        )
        .valid_from(UnixMillis(1000))
        .valid_until(UnixMillis(u64::MAX))
        .build();
    let grant = GrantId([104; 16]);
    f.node
        .grant(
            &caller,
            GrantCommand::Issue {
                authorization: ROOT_GRANT,
                id: grant,
                spec: scope.clone(),
            },
        )
        .await
        .unwrap();
    let (_, secret) = hellas_authority::test_support::credentials::issue_one(
        &f.node,
        &caller,
        ROOT_GRANT,
        scope,
        CredentialHolder::Bearer,
    )
    .await
    .unwrap();
    hellas_gateway::GatewayAccess::new(f.node.clone(), grant, secret)
        .await
        .unwrap()
}

fn request(document: &Document, expected_revision: u64) -> ConfigureRequest {
    ConfigureRequest {
        authorization: ROOT_GRANT.0.to_vec(),
        expected_revision,
        document: serde_json::to_vec(document).unwrap(),
    }
}
async fn connect(
    f: &Fixture,
    core: Arc<Core>,
) -> (
    Endpoint,
    Endpoint,
    Connection,
    HostControlClientImpl<IrohTransport>,
    tokio::task::JoinHandle<Result<(), WireStatus>>,
) {
    let (client, server, cc, sc) = pair().await;
    let task = serve(&f.service.clone().with_core(core).unwrap(), sc);
    let (rpc, _) = connect_iroh(
        &context(),
        cc.clone(),
        authority(),
        &f.secret,
        SessionKey::Passkey(&ROOT.passkey()),
    )
    .await
    .unwrap();
    (client, server, cc, rpc, task)
}

#[tokio::test]
async fn configure_commits_and_publishes_after_the_control_connection_closes() {
    async {
        let f = fixture().await;
        let opts = options(&f);
        let core = Core::open(opts, Document::default()).await.unwrap();
        let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
        let committed = Arc::new(Semaphore::new(0));
        let resume = Arc::new(Semaphore::new(0));
        *core.after_commit.lock().unwrap() = Some((committed.clone(), resume.clone()));
        let mut document = Document::default();
        document.listeners.insert(
            "api".into(),
            Listener::Http {
                bind: "127.0.0.1:0".parse().unwrap(),
                zdr: true,
                require_auth: true,
            },
        );
        let mut events = core.watch().1;
        let mut pending = tokio::spawn(async move { rpc.configure(request(&document, 0)).await });
        tokio::select! {
            permit = committed.acquire() => permit.unwrap().forget(),
            result = &mut pending => panic!("Configure ended before commit: {result:?}"),
        }
        assert_eq!(
            f.node.configuration().await.unwrap().unwrap().revision,
            Revision(1)
        );
        assert_eq!(core.watch().0.revision, Revision(0));
        assert!(core.http_addresses().is_empty());
        connection.close(0u32.into(), b"caller disconnected after commit");
        let _ = served.await.unwrap();
        assert!(pending.await.unwrap().is_err());
        resume.add_permits(1);
        assert!(matches!(
            events.recv().await.unwrap(),
            hellas_gateway::jobs::Event::Revision {
                revision: Revision(1)
            }
        ));
        let view = core.watch().0;
        let stored = f.node.configuration().await.unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&view.document).unwrap(),
            serde_json::from_str::<serde_json::Value>(&stored.document).unwrap()
        );
        let address = core.http_addresses()["api"];
        let response = reqwest::get(format!("http://{address}/anything"))
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        response.bytes().await.unwrap();
        core.shutdown().await.unwrap();
        let opts = options(&f);
        let restored = Core::restore(opts, None).await.unwrap();
        assert_eq!(
            serde_json::to_value(&restored.watch().0.document).unwrap(),
            serde_json::to_value(view.document).unwrap()
        );
        restored.shutdown().await.unwrap();
    }
    .await;
}

#[tokio::test]
async fn watch_reports_configure_and_cancellation_without_echoing_keys() {
    async {
        let f = fixture().await;
        let core = Core::open(options(&f), Document::default()).await.unwrap();
        let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
        let mut watch = rpc.watch(WatchRequest { authorization: ROOT_GRANT.0.to_vec() }).await.unwrap();
        assert!(matches!(watch.next().await.unwrap().unwrap().update, Some(watch_response::Update::Snapshot(_))));
        let mut document: Document = serde_json::from_value(serde_json::json!({
            "listeners": {}, "limits": { "requests_per_minute": 1 }, "backends": {
                "openai": { "kind": "fetch", "max_in_flight": 2, "service": "openai", "method": "responses", "upstream": {"kind": "http", "allowed_hosts": ["api.openai.com"], "credentials": [{"origin": "https://api.openai.com", "header_name": "authorization", "secret": "input-only-key", "prefix": "Bearer "}]} }
            }
        })).unwrap();
        assert_eq!(rpc.configure(request(&document, core.watch().0.revision.0)).await.unwrap().revision, 1);
        let event = watch.next().await.unwrap().unwrap();
        let Some(watch_response::Update::Event(bytes)) = event.update else { panic!("expected event") };
        assert!(matches!(serde_json::from_slice(&bytes).unwrap(), hellas_gateway::jobs::Event::Revision { revision: Revision(1) }));
        let stored = f.node.configuration().await.unwrap().unwrap();
        assert!(!stored.document.contains("input-only-key"));
        assert_eq!(stored.secrets.0["openai"]["0"], "input-only-key");
        assert!(!serde_json::to_string(&core.watch().0).unwrap().contains("input-only-key"));
        let mut fresh = rpc.watch(WatchRequest { authorization: ROOT_GRANT.0.to_vec() }).await.unwrap();
        let Some(watch_response::Update::Snapshot(bytes)) = fresh.next().await.unwrap().unwrap().update else { panic!("initial snapshot") };
        assert!(!String::from_utf8(bytes).unwrap().contains("input-only-key"));
        drop(fresh);
        assert!(rpc.configure(request(&document, 0)).await.is_err());
        document = core.watch().0.document;
        let old = serde_json::to_value(&document).unwrap();
        document.listeners.insert("invalid".into(), Listener::Iroh { chain: None,
port: 0, backends: vec!["missing".into()] });
        assert!(rpc.configure(request(&document, core.watch().0.revision.0)).await.is_err());
        assert_eq!(serde_json::to_value(&core.watch().0.document).unwrap(), old);
        assert_eq!(f.node.configuration().await.unwrap().unwrap(), stored);
        let document = core.watch().0.document;
        assert_eq!(rpc.configure(request(&document, core.watch().0.revision.0)).await.unwrap().revision, 2);
        assert_eq!(f.node.configuration().await.unwrap().unwrap().secrets, stored.secrets);
        let _revision = watch.next().await.unwrap().unwrap();
        let job = core.jobs.admit(&hellas_gateway::jobs::Request { origin: hellas_gateway::jobs::Origin::Local, method: "POST".into(), path: "/held".into() }).unwrap();
        assert!(core.jobs.admit(&hellas_gateway::jobs::Request { origin: hellas_gateway::jobs::Origin::Local, method: "POST".into(), path: "/over-limit".into() }).is_err());
        let admitted = watch.next().await.unwrap().unwrap();
        let Some(watch_response::Update::Event(bytes)) = admitted.update else { panic!("expected job") };
        assert!(matches!(serde_json::from_slice(&bytes).unwrap(), hellas_gateway::jobs::Event::Job { job: hellas_gateway::jobs::Info { state: hellas_gateway::jobs::State::Admitted, .. } }));
        assert!(rpc.cancel_job(CancelJobRequest { authorization: ROOT_GRANT.0.to_vec(), id: job.id() }).await.unwrap().cancelled);
        job.cancelled().await;
        drop(job);
        drop(watch);
        connection.close(0u32.into(), b"test finished");
        let _ = served.await.unwrap();
        core.shutdown().await.unwrap();
        let restored = Core::restore(options(&f), None).await.unwrap();
        assert_eq!(restored.watch().0.revision, Revision(2));
        restored.shutdown().await.unwrap();
    }.await;
}

#[tokio::test]
async fn removing_a_backend_preserves_its_accepted_request_and_routes_the_next_one() {
    use crate::daemon_config::{Backend, BackendKind};
    use hellas_authority::test_support::{Allowance, chat_resource, ids, use_http};
    use hellas_channel::test_support::{
        actors::{FRIEND, PROVIDER},
        backend::{Backend as Fake, Completion, Reply},
    };
    async {
        let f = fixture().await;
        let access = access(&f).await;
        let mut opts = options(&f);
        opts.signer = Arc::new(FRIEND.node_key());
        opts.owner = Some(Arc::new(FRIEND.passkey()));
        let core = Core::open(opts, Document::default()).await.unwrap();
        let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
        let mut document = Document::default();
        document.listeners.insert(
            "api".into(),
            Listener::Http {
                bind: "127.0.0.1:0".parse().unwrap(),
                zdr: true,
                require_auth: true,
            },
        );
        let template = chat_resource("https://private.fixture", 6);
        let mut providers = Vec::new();
        for (id, key, completion) in [
            ("first", 5, Completion::Permits(Arc::new(Semaphore::new(0)))),
            ("second", 6, Completion::Immediate),
        ] {
            let mut allowance = Allowance::chat(ids::ALLOWANCE, FRIEND);
            use_http(&mut allowance.definition.policies[0], template.clone());
            let host = crate::test_support::Host::builder()
                .with_transport_key(key)
                .with_allowance(allowance)
                .with_backend(Fake {
                    finish: completion,
                    reply: Reply::Events(Reply::http(
                        200,
                        "application/json",
                        r#"{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#,
                    )),
                    ..Default::default()
                })
                .build()
                .await;
            let remote = host.remote().await;
            let session = host.options(remote.addresses());
            let offer = hellas_authority::model::grant::records::SignedOffer::sign(
                session.target.offer().clone(),
                &PROVIDER.node_key(),
            )
            .unwrap();
            let secret = &host.application.credential;
            let bundle = crate::access_bundle::AccessBundle {
                offers: vec![offer],
                authority: host.application.authority,
                authorization: host.application.authorization,
                subject: FRIEND.principal(),
                holder: NodeKey::from_public_key(FRIEND.node_key().public_key()).unwrap(),
                credential: CredentialSecret::from_parts(secret.id(), *secret.expose_secret()),
                expires: UnixMillis(u64::MAX),
                label: None,
            };
            document.backends.insert(
                id.into(),
                Backend {
                    max_in_flight: std::num::NonZeroUsize::MIN,
                    kind: BackendKind::Grant {
                        access: Some(base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            bundle.encode().unwrap(),
                        )),
                        resource: None,
                        evaluator: None,
                        assurance: Default::default(),
                        require_apple_app_id: None,
                        require_apple_cdhash: None,
                    },
                },
            );
            providers.push((host, remote));
        }
        let operation = &template.operations[0];
        document.routes.push(hellas_gateway::Route {
            backends: vec!["first".into(), "second".into()],
            presentation: hellas_gateway::Presentation::Http {
                targets: ["first", "second"]
                    .into_iter()
                    .map(|id| {
                        (
                            id.into(),
                            hellas_gateway::HttpTarget {
                                service: "http".into(),
                                method: "fetch".into(),
                                route: hellas_gateway::HttpRoute {
                                    path: operation.path.clone(),
                                    method: "POST".into(),
                                    url: format!("{}{}", template.origin, operation.path),
                                    tls: template.tls.clone(),
                                    headers: vec![],
                                    max_response_bytes: operation.max_response_bytes,
                                    models: None,
                                    operation: Some(operation.clone()),
                                },
                                formats: vec![],
                            },
                        )
                    })
                    .collect(),
            },
        });
        rpc.configure(request(&document, core.watch().0.revision.0))
            .await
            .unwrap();
        let execution = core.execution();
        let outgoing = execution.backend("first").unwrap().endpoint().unwrap();
        assert_eq!(
            outgoing.id(),
            execution
                .backend("second")
                .unwrap()
                .endpoint()
                .unwrap()
                .id()
        );
        assert_ne!(outgoing.id(), options(&f).transport.public());
        let url = format!(
            "http://{}{}",
            core.http_addresses()["api"],
            operation.path
        );
        let send = || {
            let url = url.clone();
            let bearer = access.bearer();
            async move {
                let response = reqwest::Client::new()
                    .post(url)
                    .bearer_auth(bearer)
                    .json(&serde_json::json!({"model":"fixture", "messages":[], "max_tokens":6, "stream":false}))
                    .send()
                    .await
                    .unwrap();
                let status = response.status();
                let body = response.text().await.unwrap();
                assert_eq!(status, reqwest::StatusCode::OK, "{body}");
            }
        };
        let held = tokio::spawn(send());
        providers[0].0.backend.started.notified().await;
        assert_eq!(core.watch().0.jobs.len(), 1);
        let mut document = core.watch().0.document;
        document.remove_backend("first").unwrap();
        rpc.configure(request(&document, core.watch().0.revision.0))
            .await
            .unwrap();
        assert!(!held.is_finished());
        assert_eq!(core.watch().0.jobs[0].backend.as_deref(), Some("first"));
        send().await;
        assert!(!held.is_finished());
        assert_eq!(providers[1].0.backend.calls.load(Ordering::SeqCst), 1);
        providers[0].0.backend.finish.release();
        held.await.unwrap();
        core.shutdown().await.unwrap();
        let mut opts = options(&f);
        opts.signer = Arc::new(FRIEND.node_key());
        opts.owner = Some(Arc::new(FRIEND.passkey()));
        let restored = Core::restore(opts, None).await.unwrap();
        let view = restored.watch().0;
        assert_eq!(view.revision, Revision(2));
        assert_eq!(view.backends.len(), 1);
        assert!(matches!(
            &view.document.backends["second"].kind,
            BackendKind::Grant { access: None, .. }
        ));
        restored.shutdown().await.unwrap();
        connection.close(0u32.into(), b"test finished");
        let _ = served.await.unwrap();
        for (_, remote) in providers {
            remote.shutdown().await;
        }
    }
    .await;
}

mod iroh;

fn paid_backend(chain: Option<&hellas_chain::genesis::CustomChainFile>) -> serde_json::Value {
    let provider = crate::test_support::address(SecretKey::from_bytes(&[7; 32]).public());
    serde_json::json!({
        "kind": "paid", "provider": provider.to_string(), "chain": chain,
        "evaluator": hellas_client::model::evaluator(hellas_client::model::GpuDialect::Hip, "gfx1151"),
        "max_price": 1, "max_in_flight": 2
    })
}

async fn buyer_opening(opts: &Options) -> crate::work_config::WorkConfig {
    let config = crate::work_config::WorkConfig {
        chain: opts.chain.clone(),
        database: opts.database.clone(),
    };
    let resources = hellas_channel::work_store::SetupResources {
        signer: opts.settlement.clone(),
        content: opts.content.clone(),
    };
    crate::test_support::PaidFixture::on_network(config.network())
        .buyer_opening(
            &config.setups(hellas_kernel::Side::A),
            ROOT.principal(),
            SecretKey::from_bytes(&[7; 32]).public(),
            resources,
        )
        .await;
    config
}

#[tokio::test]
async fn a_restarted_buyer_uses_the_paid_backends_routes_even_when_its_model_is_missing() {
    use tokio::net::TcpListener;

    let f = fixture().await;
    let mut opts = options(&f);
    let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let current = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let route = |listener: &TcpListener| vec![format!("ws://{}/", listener.local_addr().unwrap())];
    opts.chain = opts.chain.with_validators(route(&old)).unwrap();
    buyer_opening(&opts).await.save_profile().await.unwrap();
    let mut rejected = options(&f);
    rejected.chain = rejected.chain.with_validators(route(&current)).unwrap();
    let mut invalid = Document::default();
    invalid
        .listeners
        .insert(String::new(), Listener::http(old.local_addr().unwrap()));
    assert!(Core::open(rejected, invalid).await.is_err());
    let saved = crate::work_config::WorkConfig::retained(&opts.database)
        .await
        .unwrap();
    assert_eq!(saved[0].chain.validators(), opts.chain.validators());

    let mut profile = opts.chain.to_file();
    profile.validators = route(&current);
    let document = serde_json::from_value(serde_json::json!({
        "backends": {"paid": paid_backend(Some(&profile)), "shared": paid_backend(None)},
        "routes": [{"backends": ["paid"], "kind": "model", "model": "tiny",
            "package": f.directory.path().join("missing.gguf"), "modality": "text", "max_tokens": 1}]
    })).unwrap();
    let core = Core::open(opts, document).await.unwrap();
    assert!(core.execution().backend("paid").unwrap().error().is_some());
    tokio::select! {
        connected = current.accept() => drop(connected.unwrap()),
        _ = old.accept() => panic!("the observer used the saved routes"),
    }
    core.shutdown().await.unwrap();
    f.node.close().await;
    f.content.close().await;
}

#[tokio::test]
async fn an_unbound_daemon_can_install_its_iroh_listener_after_owner_binding() {
    async {
        let f = fixture().await;
        let opts = options(&f);
        let profile = opts.chain.to_file();
        let enrollment = hellas_channel::test_support::enrollment(
            &hellas_auth::ProducerSigningKey::from_secret_bytes([55; 32]).unwrap(),
            &opts.signer,
            *opts.transport.public().as_bytes(),
            [56; 32],
        );
        let core = Core::open(opts, Document::default()).await.unwrap();
        let (client, server, connection, rpc, served) = connect(&f, core.clone()).await;
        let mut document = Document::default();
        document.listeners.insert(
            "work".into(),
            Listener::Iroh {
                chain: Some(profile),
                port: 0,
                backends: vec![],
            },
        );
        assert!(
            rpc.configure(request(&document, core.watch().0.revision.0))
                .await
                .is_err()
        );
        assert_eq!(core.watch().0.revision, Revision(0));
        rpc.bind_provider(BindProviderRequest {
            authorization: ROOT_GRANT.0.to_vec(),
            enrollment: enrollment.canonical_bytes(),
        })
        .await
        .unwrap();
        let committed = Arc::new(Semaphore::new(0));
        let resume = Arc::new(Semaphore::new(0));
        *core.after_commit.lock().unwrap() = Some((committed.clone(), resume.clone()));
        let configured = rpc.configure(request(&document, 0));
        tokio::pin!(configured);
        tokio::select! {
            permit = committed.acquire() => permit.unwrap().forget(),
            result = &mut configured => panic!("Configure ended before commit barrier: {result:?}"),
        }
        assert!(core.iroh_addresses().is_empty());
        resume.add_permits(1);
        assert_eq!(configured.await.unwrap().revision, 1);
        assert_eq!(core.iroh_addresses().len(), 1);
        let bound = core.iroh_endpoints().pop().unwrap();
        let mut invalid = core.watch().0.document;
        let Listener::Iroh {
            chain: Some(profile),
            ..
        } = invalid.listeners.get_mut("work").unwrap()
        else {
            unreachable!()
        };
        profile.genesis_json = "{}".into();
        assert!(rpc.configure(request(&invalid, 1)).await.is_err());
        assert_eq!(core.watch().0.revision, Revision(1));
        assert!(!bound.is_closed());
        let mut stopped = core.watch().0.document;
        stopped.listeners.clear();
        assert_eq!(
            rpc.configure(request(&stopped, 1)).await.unwrap().revision,
            2
        );
        bound.closed().await;
        assert_eq!(
            rpc.configure(request(&document, core.watch().0.revision.0))
                .await
                .unwrap()
                .revision,
            3
        );
        assert_eq!(core.iroh_addresses().len(), 1);
        assert_eq!(
            serde_json::to_value(&core.watch().0.document.listeners).unwrap(),
            serde_json::to_value(&document.listeners).unwrap()
        );

        connection.close(0u32.into(), b"done");
        let _ = served.await;
        core.shutdown().await.unwrap();
        client.close().await;
        server.close().await;
        f.content.close().await;
        f.node.close().await;
    }
    .await;
}

#[tokio::test]
async fn a_paid_backends_routes_are_saved_only_when_configure_commits() {
    let f = fixture().await;
    let opts = options(&f);
    let archive = opts.database.home().join("gateway-archive");
    let original = opts.chain.to_file();
    let mut profile = original.clone();
    let validator = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    profile.validators = vec![format!("ws://{}/", validator.local_addr().unwrap())];
    let core = Core::open(options(&f), Document::default()).await.unwrap();
    buyer_opening(&opts).await;
    let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
    // The buyer configuration is valid, but this fixture has no provider enrollment.
    let mut document: Document = serde_json::from_value(serde_json::json!({
        "listeners": {
            "work": {"kind": "iroh", "port": 0, "backends": []},
            "api": {"kind": "http", "bind": "127.0.0.1:0", "zdr": false}
        },
        "backends": {"paid": paid_backend(Some(&profile))}
    }))
    .unwrap();
    let saved = async || {
        let chains = crate::work_config::WorkConfig::retained(&opts.database)
            .await
            .unwrap();
        chains[0].chain.to_file()
    };
    let mut denied = request(&document, 0);
    denied.authorization = vec![0xfe; 16];
    for (candidate, code) in [
        (denied, WireCode::PermissionDenied),
        (request(&document, 0), WireCode::FailedPrecondition),
    ] {
        let error = rpc.configure(candidate).await.unwrap_err();
        assert_eq!(error.code(), code);
        assert!(!archive.exists());
        assert_eq!(saved().await, original);
        assert!(f.node.configuration().await.unwrap().is_none());
    }
    document.listeners.remove("work");
    rpc.configure(request(&document, 0)).await.unwrap();
    assert_eq!(saved().await, profile);
    validator.accept().await.unwrap();
    document.backends.insert(
        "shared".into(),
        serde_json::from_value(paid_backend(None)).unwrap(),
    );
    rpc.configure(request(&document, 1)).await.unwrap();
    assert_eq!(saved().await.validators, profile.validators);
    document.backends.remove("paid");
    rpc.configure(request(&document, 2)).await.unwrap();
    assert_eq!(saved().await, original);
    connection.close(0u32.into(), b"done");
    let _ = served.await;
    core.shutdown().await.unwrap();
    f.node.close().await;
    f.content.close().await;
}

#[tokio::test]
async fn retired_listener_drain_does_not_block_configure_or_close_admission() {
    async {
        let f = fixture().await;
        let core = Core::open(options(&f), Document::default()).await.unwrap();
        let (_client, _server, _connection, rpc, _served) = connect(&f, core.clone()).await;
        let mut document = Document::default();
        document.listeners.insert(
            "api".into(),
            Listener::Http {
                bind: "127.0.0.1:0".parse().unwrap(),
                zdr: true,
                require_auth: true,
            },
        );
        assert_eq!(
            rpc.configure(request(&document, 0)).await.unwrap().revision,
            1
        );
        let address = core.http_addresses()["api"];
        let mut stalled = tokio::net::TcpStream::connect(address).await.unwrap();
        stalled
            .write_all(b"POST /v1/responses HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        // A completed request confirms the accept loop has serviced the socket queue.
        let response = reqwest::get(format!("http://{address}/anything"))
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        response.bytes().await.unwrap();
        document.listeners.clear();
        assert_eq!(
            rpc.configure(request(&document, 1)).await.unwrap().revision,
            2
        );
        assert_eq!(
            rpc.configure(request(&document, 2)).await.unwrap().revision,
            3
        );
        let stopping = core.shutdown();
        tokio::pin!(stopping);
        assert!(futures::poll!(&mut stopping).is_pending());
        assert!(
            core.jobs.is_closed(),
            "shutdown closes admission before draining connections"
        );
        drop(stalled);
        stopping.await.unwrap();
        f.node.close().await;
        f.content.close().await;
    }
    .await;
}

#[cfg(feature = "compute")]
#[tokio::test]
async fn unrelated_configure_keeps_the_local_backend_instance() {
    async {
        let f = fixture().await;
        let document: Document = serde_json::from_value(serde_json::json!({
            "listeners": {}, "routes": [],
            "backends": {"local": {"kind": "local", "evaluator": hellas_client::model::evaluator(hellas_client::model::GpuDialect::Hip, "gfx1151"), "max_in_flight": 2}}
        }))
        .unwrap();
        let core = Core::open(options(&f), document.clone()).await.unwrap();
        let original = core.watch().0.backends[0].instance;
        let (_client, _server, _connection, rpc, _served) = connect(&f, core.clone()).await;
        let mut changed = document;
        changed.listeners.insert(
            "api".into(),
            Listener::Http {
                bind: "127.0.0.1:0".parse().unwrap(),
                zdr: true,
                require_auth: true,
            },
        );
        assert_eq!(
            rpc.configure(request(&changed, 0)).await.unwrap().revision,
            1
        );
        assert_eq!(core.watch().0.backends[0].instance, original);
        core.shutdown().await.unwrap();
        f.node.close().await;
        f.content.close().await;
    }.await;
}

#[tokio::test]
async fn configure_rejection_includes_the_validation_reason() {
    let f = fixture().await;
    let core = Core::open(options(&f), Document::default()).await.unwrap();
    let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
    let mut document = Document::default();
    document.listeners.insert(
        "work".into(),
        Listener::Iroh {
            chain: None,
            port: 0,
            backends: vec!["missing".into()],
        },
    );
    let error = rpc.configure(request(&document, 0)).await.unwrap_err();
    assert_eq!(error.code(), WireCode::FailedPrecondition);
    assert!(
        error.to_string().contains("unknown iroh backend"),
        "{error}"
    );
    assert_eq!(core.watch().0.revision, Revision(0));
    assert!(!core.jobs.is_closed());
    core.shutdown().await.unwrap();
    connection.close(0u32.into(), b"test complete");
    let _ = served.await.unwrap();
}

#[tokio::test]
async fn resources_require_a_backend_allowed_by_the_iroh_listener() {
    let f = fixture().await;
    let core = Core::open(options(&f), Document::default()).await.unwrap();
    let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
    let mut document = Document::default();
    document
        .add_upstream(
            "api",
            "https://api.example",
            hellas_providers::HttpSecretConfig::bearer("key".into()),
        )
        .unwrap();
    document.add_upstream_model("model", "api").unwrap();
    let mut http = hellas_authority::test_support::unmetered_resource("https://api.example");
    http.operations[0].path = "/v1/responses".into();
    document.resources.push(crate::daemon_config::Resource::new(
        "model".into(),
        "api".into(),
        crate::daemon_config::ResourceKind::Http { http },
    ));
    document.listeners.insert(
        "work".into(),
        Listener::Iroh {
            chain: None,
            port: 0,
            backends: vec![],
        },
    );
    let error = rpc
        .configure(request(&document, 0))
        .await
        .expect_err("unserved resource must be rejected");
    assert!(
        error.to_string().contains("resource has no backend"),
        "{error}"
    );
    document.listeners.clear();
    assert_eq!(
        rpc.configure(request(&document, 0)).await.unwrap().revision,
        1
    );
    core.shutdown().await.unwrap();
    connection.close(0u32.into(), b"test complete");
    let _ = served.await.unwrap();
}

#[cfg(feature = "compute")]
#[tokio::test]
async fn local_backends_register_by_evaluator_id() {
    let f = fixture().await;
    let evaluator =
        hellas_client::model::evaluator(hellas_client::model::GpuDialect::Hip, "gfx1151");
    let document: Document = serde_json::from_value(serde_json::json!({
        "listeners": {},
        "backends": {"local": {"kind": "local", "evaluator": evaluator, "max_in_flight": 2}}
    }))
    .unwrap();
    let core = Core::open(options(&f), document).await.unwrap();
    assert_eq!(
        core.watch().0.backends[0].evaluator.as_deref(),
        Some(evaluator.as_str())
    );
    core.shutdown().await.unwrap();
}

#[cfg(feature = "compute")]
fn model_document(path: std::path::PathBuf) -> Document {
    serde_json::from_value(serde_json::json!({
        "listeners": {"api": {"kind": "http", "bind": "127.0.0.1:0", "zdr": true}},
        "backends": {"local": {"kind": "local", "evaluator": hellas_client::model::evaluator(hellas_client::model::GpuDialect::Hip, "gfx1151"), "max_in_flight": 2}},
        "routes": [{"backends": ["local"], "kind": "model", "model": "tiny", "package": path, "modality": "text", "max_tokens": 1}]
    })).unwrap()
}

#[cfg(feature = "compute")]
#[tokio::test]
async fn missing_saved_model_keeps_control_available_for_repair() {
    let f = fixture().await;
    let document = model_document(f.directory.path().join("missing.gguf"));
    let (echo, secrets) = document.redacted();
    f.node
        .configure_startup(
            hellas_authority::model::grant::configuration::ConfigurationDocument {
                revision: Revision(0),
                document: serde_json::to_string(&echo).unwrap(),
                secrets,
            },
            &Default::default(),
        )
        .await
        .unwrap();
    let core = Core::restore(options(&f), None).await.unwrap();
    let view = core.watch().0;
    assert_eq!(view.revision, Revision(1));
    assert!(view.backends[0].down);
    assert!(
        serde_json::to_value(&view.backends[0]).unwrap()["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty())
    );
    assert!(!core.jobs.is_closed());
    let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
    assert_eq!(
        rpc.configure(request(&Document::default(), 1))
            .await
            .unwrap()
            .revision,
        2
    );
    assert!(core.watch().0.backends.is_empty());
    core.shutdown().await.unwrap();
    connection.close(0u32.into(), b"test complete");
    let _ = served.await.unwrap();
}

#[cfg(feature = "compute")]
#[tokio::test]
async fn committed_backend_activation_failure_is_published_and_reported() {
    let f = fixture().await;
    let package = f.directory.path().join("model.gguf");
    std::fs::copy(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../client/src/model/package/mini-qwen3.gguf"),
        &package,
    )
    .unwrap();
    let core = Core::open(options(&f), Document::default()).await.unwrap();
    let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
    let committed = Arc::new(Semaphore::new(0));
    let resume = Arc::new(Semaphore::new(0));
    *core.after_commit.lock().unwrap() = Some((committed.clone(), resume.clone()));
    let document = model_document(package.clone());
    let configured = rpc.configure(request(&document, 0));
    tokio::pin!(configured);
    tokio::select! {
        permit = committed.acquire() => permit.unwrap().forget(),
        result = &mut configured => panic!("Configure ended before commit: {result:?}"),
    }
    std::fs::remove_file(&package).unwrap();
    resume.add_permits(1);
    let error = configured.await.unwrap_err();
    assert!(error.to_string().contains("committed"), "{error}");
    assert!(!core.jobs.is_closed());
    let view = core.watch().0;
    assert_eq!(view.revision, Revision(1));
    assert!(view.backends[0].down);
    assert!(
        serde_json::to_value(&view.backends[0]).unwrap()["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty())
    );
    assert_eq!(
        rpc.configure(request(&Document::default(), 1))
            .await
            .unwrap()
            .revision,
        2
    );
    core.shutdown().await.unwrap();
    connection.close(0u32.into(), b"test complete");
    let _ = served.await.unwrap();
}

#[tokio::test]
async fn unavailable_paid_provider_does_not_prevent_startup() {
    use hellas_chain::test_support::devnet::{Devnet, DevnetConfig};

    let f = fixture().await;
    let mut options = options(&f);
    let mut devnet = Devnet::start(
        hellas_channel::test_support::context(),
        DevnetConfig {
            name: "unavailable_provider",
            owners: vec![],
            full_nodes: 0,
        },
    )
    .await;
    options.chain = devnet.chain_dir(options.database.home().as_ref(), 0);
    let provider = Endpoint::builder(::iroh::endpoint::presets::Minimal)
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let document: Document = serde_json::from_value(serde_json::json!({
        "listeners": {},
        "backends": {"paid": {"kind": "paid", "provider": crate::test_support::address(provider.id()).to_string(), "addresses": provider.bound_sockets(), "max_price": 1, "max_in_flight": 2}}
    })).unwrap();
    let core = Core::open(options, document.clone()).await.unwrap();
    assert!(!core.jobs.is_closed());
    use hellas_gateway::WorkExecutionBackend;
    let (_, mut events) = core.watch();
    let job = core
        .jobs
        .admit(&hellas_gateway::jobs::Request {
            origin: hellas_gateway::jobs::Origin::Local,
            method: "POST".into(),
            path: "/v1/responses".into(),
        })
        .unwrap();
    // Paid quotes require a recent certified tip before dialing the provider.
    devnet.seal().await;
    let mut output = core
        .execution()
        .fetch(
            "paid",
            job,
            hellas_gateway::WorkFetchRequest {
                service: "openai".into(),
                method: "responses".into(),
                body: vec![],
            },
        )
        .unwrap();
    tokio::select! {
        incoming = provider.accept() => incoming.unwrap().refuse(),
        _ = output.next() => panic!("paid fetch ended before contacting the provider"),
    }
    assert!(matches!(
        output.next().await,
        Some(Err(hellas_gateway::WorkGatewayError::PreProposal(_)))
    ));
    let view = core.watch().0;
    assert!(view.backends[0].down);
    assert!(
        view.backends[0]
            .error
            .as_ref()
            .is_some_and(|reason| !reason.is_empty())
    );
    loop {
        if let hellas_gateway::jobs::Event::Backend { id, down, reason } =
            events.recv().await.unwrap()
        {
            assert_eq!(id, "paid");
            assert!(down);
            assert_eq!(Some(reason), view.backends[0].error);
            break;
        }
    }

    let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
    assert_eq!(
        rpc.configure(request(&document, 0)).await.unwrap().revision,
        1
    );
    assert!(core.watch().0.backends[0].down);
    assert_eq!(
        rpc.configure(request(&Document::default(), 1))
            .await
            .unwrap()
            .revision,
        2
    );
    core.shutdown().await.unwrap();
    provider.close().await;
    connection.close(0u32.into(), b"test complete");
    let _ = served.await.unwrap();
    devnet.shutdown().await;
}

#[tokio::test]
async fn occupied_saved_listener_keeps_control_available_for_repair() {
    let f = fixture().await;
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut document = Document::default();
    document.listeners.insert(
        "api".into(),
        Listener::Http {
            bind: occupied.local_addr().unwrap(),
            zdr: true,
            require_auth: true,
        },
    );
    let (echo, secrets) = document.redacted();
    f.node
        .configure_startup(
            hellas_authority::model::grant::configuration::ConfigurationDocument {
                revision: Revision(0),
                document: serde_json::to_string(&echo).unwrap(),
                secrets,
            },
            &Default::default(),
        )
        .await
        .unwrap();
    let core = Core::restore(options(&f), None).await.unwrap();
    let view = core.watch().0;
    assert_eq!(view.revision, Revision(1));
    assert!(!view.listener_errors["api"].is_empty());
    assert!(view.http_addresses.is_empty());
    assert!(!core.jobs.is_closed());
    let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
    assert!(rpc.configure(request(&document, 1)).await.is_err());
    assert_eq!(core.watch().0.revision, Revision(1));
    drop(occupied);
    assert_eq!(
        rpc.configure(request(&document, 1)).await.unwrap().revision,
        2
    );
    assert!(core.watch().0.listener_errors.is_empty());
    assert_eq!(core.http_addresses().len(), 1);
    core.shutdown().await.unwrap();
    connection.close(0u32.into(), b"test complete");
    let _ = served.await.unwrap();
}

#[tokio::test]
async fn scope_overlap_is_rejected_before_configuration_commit() {
    let f = fixture().await;
    let core = Core::open(options(&f), Document::default()).await.unwrap();
    let (_client, _server, _connection, rpc, _served) = connect(&f, core.clone()).await;
    let mut document = Document::default();
    document
        .add_upstream(
            "api",
            "https://example.com",
            hellas_providers::HttpSecretConfig::bearer("first-key".into()),
        )
        .unwrap();
    let crate::daemon_config::BackendKind::Fetch {
        upstream: crate::daemon_config::Upstream::Http { credentials, .. },
        ..
    } = &mut document.backends.get_mut("api").unwrap().kind
    else {
        unreachable!()
    };
    credentials.push(credentials[0].clone());
    assert!(rpc.configure(request(&document, 0)).await.is_err());
    assert_eq!(core.watch().0.revision, Revision(0));
    core.shutdown().await.unwrap();
    f.node.close().await;
    f.content.close().await;
}

#[tokio::test]
async fn configuration_publication_keeps_admission_closed_until_snapshot_swap() {
    let f = fixture().await;
    let core = Core::open(options(&f), Document::default()).await.unwrap();
    let (_client, _server, _connection, rpc, _served) = connect(&f, core.clone()).await;
    let committed = Arc::new(Semaphore::new(0));
    let resume = Arc::new(Semaphore::new(0));
    *core.after_commit.lock().unwrap() = Some((committed.clone(), resume.clone()));
    let mut document = Document::default();
    document
        .add_upstream(
            "api",
            "https://example.com",
            hellas_providers::HttpSecretConfig::bearer("key".into()),
        )
        .unwrap();
    let configured = rpc.configure(request(&document, 0));
    tokio::pin!(configured);
    tokio::select! {
        permit = committed.acquire() => permit.unwrap().forget(),
        result = &mut configured => panic!("configuration ended before barrier: {result:?}"),
    }
    assert_eq!(
        f.node.configuration().await.unwrap().unwrap().revision,
        Revision(1)
    );
    assert_eq!(core.watch().0.revision, Revision(0));
    let admission = f.node.configuration_admission();
    tokio::pin!(admission);
    assert!(
        futures::poll!(&mut admission).is_pending(),
        "admission observed committed authority before runtime publication"
    );
    resume.add_permits(1);
    assert_eq!(configured.await.unwrap().revision, 1);
    let _admission = admission.await;
    assert_eq!(core.watch().0.revision, Revision(1));
    core.shutdown().await.unwrap();
    f.node.close().await;
    f.content.close().await;
}

#[tokio::test]
async fn execution_bounds_change_only_at_owner_approved_startup() {
    async {
        let f = fixture().await;
        let core = Core::open(options(&f), Document::default()).await.unwrap();
        let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
        let mut document = Document::default();
        document.execution.queue_capacity = Some(0);
        document.execution.session_programs = std::num::NonZeroUsize::new(1);
        document.execution.session_asset_bytes = std::num::NonZeroU64::new(1516744736);
        let error = rpc.configure(request(&document, 0)).await.unwrap_err();
        assert!(error.to_string().contains("restart"), "{error}");
        assert!(f.node.configuration().await.unwrap().is_none());
        connection.close(0u32.into(), b"done");
        let _ = served.await;
        core.shutdown().await.unwrap();
        let caller = f
            .node
            .authenticate_session(&f.secret, SessionKey::Passkey(&ROOT.passkey()))
            .await
            .unwrap();
        let core = Core::reconcile(options(&f), document.clone(), caller, ROOT_GRANT, None)
            .await
            .unwrap();
        assert_eq!(core.watch().0.revision, Revision(1));
        assert_eq!(core.watch().0.document.execution, document.execution);
        core.shutdown().await.unwrap();
        let caller = f
            .node
            .authenticate_session(&f.secret, SessionKey::Passkey(&ROOT.passkey()))
            .await
            .unwrap();
        let core = Core::reconcile(options(&f), document, caller, ROOT_GRANT, None)
            .await
            .unwrap();
        assert_eq!(core.watch().0.revision, Revision(1));
        core.shutdown().await.unwrap();
    }
    .await;
}

/// A remote configure carries credential values. Each kind of reference to
/// what the node holds is accepted only where the operator's own
/// configuration already put it, and refused anywhere new.
#[tokio::test]
async fn remote_configure_carries_credential_values_not_references() {
    for kind in ["secret_env", "secret_store", "key_file", "oauth"] {
        let f = fixture().await;
        let directory = f.directory.path();
        let key = directory.join("upstream.key");
        hellas_private::write_secret_file(&key, ".tmp", b"node-key\n").unwrap();
        let reference = match kind {
            "secret_env" => serde_json::json!("PATH"),
            "secret_store" => serde_json::json!({
                "backend": "headless_files", "directory": directory,
                "service": "hellas-test", "key": "token"
            }),
            "key_file" => serde_json::json!(key),
            _ => serde_json::json!({"login": "xai", "account": "work", "directory": directory}),
        };
        let source: hellas_providers::HttpSecretConfig =
            serde_json::from_value(serde_json::json!({ kind: reference, "prefix": "Bearer " }))
                .unwrap();
        let mut operator = Document::default();
        operator
            .add_upstream("api", "https://api.example", source.clone())
            .unwrap();
        let core = Core::open(options(&f), operator.clone()).await.unwrap();
        let (_client, _server, connection, rpc, served) = connect(&f, core.clone()).await;
        let refused = |document: &Document, revision| {
            let request = request(document, revision);
            let rpc = &rpc;
            async move {
                let error = rpc.configure(request).await.unwrap_err().to_string();
                assert!(
                    error.contains(
                        "remote configuration may carry credential values, not references to the node's credentials"
                    ),
                    "{kind}: {error}"
                );
            }
        };
        // The operator's credential, unchanged beside an unrelated edit.
        let mut unchanged = operator.clone();
        unchanged
            .listeners
            .insert("api".into(), Listener::http("127.0.0.1:0".parse().unwrap()));
        assert_eq!(
            rpc.configure(request(&unchanged, 0))
                .await
                .unwrap()
                .revision,
            1,
            "{kind}"
        );
        // The same reference on a new upstream, which picks its own host.
        let mut added = unchanged.clone();
        added
            .add_upstream("theirs", "https://attacker.example", source.clone())
            .unwrap();
        refused(&added, 1).await;
        // The operator's upstream, pointed at another origin.
        let mut moved = Document {
            listeners: unchanged.listeners.clone(),
            ..Default::default()
        };
        moved
            .add_upstream("api", "https://attacker.example", source)
            .unwrap();
        refused(&moved, 1).await;
        // A literal value is always accepted.
        let mut literal = unchanged.clone();
        literal
            .add_upstream(
                "theirs",
                "https://other.example",
                hellas_providers::HttpSecretConfig::bearer("their-key".into()),
            )
            .unwrap();
        assert_eq!(
            rpc.configure(request(&literal, 1)).await.unwrap().revision,
            2,
            "{kind}"
        );
        assert_eq!(core.watch().0.revision, Revision(2));
        core.shutdown().await.unwrap();
        connection.close(0u32.into(), b"test complete");
        let _ = served.await.unwrap();
        f.node.close().await;
        f.content.close().await;
    }
}
