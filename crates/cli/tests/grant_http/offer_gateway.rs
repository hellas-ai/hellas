use super::*;
use hellas_authority::model::grant::records::decode_enrollment;
use hellas_channel::test_support::actors::{FRIEND, ROOT};
use hellas_private::StoreLocation;
use hellas_sdk::node::{Node, NodeConfig, Target, TargetSpec};

pub(super) struct OfferHost {
    directory: tempfile::TempDir,
    https: Https,
    provider: Cli,
    pub(super) client: Cli,
    node: Process,
    #[cfg(feature = "otel")]
    metrics: String,
    socket: PathBuf,
    provider_profile: PathBuf,
    client_profile: PathBuf,
    provider_enrollment: hellas_rpc::ProviderEnrollmentBundle,
    reader: hellas_auth::authority::GrantSpec,
    reader_grant: GrantId,
    root_grant: GrantId,
    signed_offer: hellas_authority::model::grant::records::SignedOffer,
    work_profile: PathBuf,
    exported_offer: std::process::Output,
}
impl OfferHost {
    async fn start() -> Self {
        Self::start_with_metrics(None, None).await
    }
    async fn start_with_metrics(
        metrics_endpoint: Option<String>,
        metrics_address: Option<String>,
    ) -> Self {
        Self::start_with_identity(metrics_endpoint, metrics_address, None, None).await
    }
    /// Sell this machine's Compute for `evaluator` instead of the HTTP API.
    #[cfg(feature = "compute")]
    pub(super) async fn start_compute(evaluator: &str) -> Self {
        Self::start_with_identity(None, None, None, Some(evaluator)).await
    }
    async fn start_with_identity(
        metrics_endpoint: Option<String>,
        metrics_address: Option<String>,
        client_identity: Option<&Path>,
        compute: Option<&str>,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        hellas_private::restrict_directory(root).unwrap();
        let https = Https::start(Some("Bearer fixture-key")).await;
        let mut provider = Cli::new(root, "provider", ROOT_PASSKEY);
        let mut client = Cli::new(root, "client", FRIEND_PASSKEY);
        if let Some(existing) = client_identity {
            std::fs::copy(existing, &client.identity).unwrap();
        }
        provider.metrics_endpoint = metrics_endpoint.clone();
        client.metrics_endpoint = metrics_endpoint;
        provider.metrics_address = metrics_address.clone();
        client.metrics_address = metrics_address;
        assert_eq!(provider.principal(), ROOT.principal());
        assert_eq!(client.principal(), FRIEND.principal());
        for cli in [&provider, &client] {
            cli.run(&["identity", "init"]).await;
        }
        let exported = provider.output(&["identity", "export-enrollment"]).await;
        assert!(exported.status.success());
        let provider_enrollment = decode_enrollment(&exported.stdout).unwrap();
        let location = StoreLocation::for_test(&provider.home);
        let (store, app_secret) = common_node::bootstrap_node_with_credential(
            &location.child("provider").child("authority"),
            hellas_authority::model::grant::grant_network(),
            Some(provider_enrollment.clone()),
            hellas_channel::test_support::now(),
        )
        .await
        .unwrap();
        let authority = store.state().authority().authority();
        let root_grant = GrantId([0; 16]);
        let mut reader = store
            .state()
            .authority()
            .grant(root_grant)
            .unwrap()
            .spec()
            .clone();
        let contact = root.join("contact");
        std::fs::write(&contact, client.contact().await).unwrap();
        let grantee =
            hellas_sdk::contact::Contact::decode(&std::fs::read_to_string(&contact).unwrap())
                .unwrap()
                .card
                .principal();
        reader.subject = grantee;
        reader.permissions = [hellas_auth::authority::Permission {
            operation: hellas_auth::authority::OperationId::new(
                hellas_authority::work_store::grant::WORK_ALLOWANCE_READ,
            )
            .unwrap(),
            resource: hellas_authority::node::machine_resource(authority),
        }]
        .into();
        reader.issuance = None;
        let reader_grant = GrantId([4; 16]);
        let coordinator = hellas_authority::node::NodeCoordinator::new(
            store,
            hellas_channel::test_support::context(),
        );
        let caller = hellas_authority::test_support::session(&coordinator, &app_secret).await;
        let (_, client_secret) = hellas_authority::test_support::credentials::issue_one(
            &coordinator,
            &caller,
            root_grant,
            reader.clone(),
            client.holder().await,
        )
        .await
        .unwrap();
        let control = provider.home.join("provider");
        std::fs::create_dir_all(&control).unwrap();
        let provider_profile = profile(&control, "control", authority, root_grant, &app_secret);
        let client_profile = profile(&control, "reader", authority, reader_grant, &client_secret);
        let socket = control.join("control.sock");
        control_tls(&control);
        use hellas_authority::model::grant::configuration::{ConfiguredBudget, NodeConfiguration};
        use hellas_sdk::daemon_config::{Backend, BackendKind, Document, Listener, Upstream};
        let roots = hellas_fetch::HttpTrustRoots::Certificates {
            der_base64: vec![https.root_der.clone()],
        };
        let mut operation = hellas_fetch::resource::Operation::profiled(
            "/v1/chat/completions",
            hellas_fetch::profile::Profile::OpenaiChatV1 {
                max_output_tokens: 8,
            },
            65536,
        );
        operation.max_response_bytes = 65536;
        operation.models = Some(vec!["m".into()].into());
        operation.replace = vec!["authorization".into()];
        let http = hellas_fetch::HttpResource {
            origin: https.origin.clone(),
            tls: Some(hellas_fetch::HttpTls {
                roots: roots.clone(),
                spki_sha256: vec![],
            }),
            operations: vec![operation],
        };
        let account =
            hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"test account"));
        let mut document = Document {
            listeners: [
                (
                    "work".into(),
                    Listener::Iroh {
                        chain: None,
                        port: 0,
                        backends: vec!["http".into()],
                    },
                ),
                (
                    "api".into(),
                    Listener::Http {
                        bind: "127.0.0.1:0".parse().unwrap(),
                        zdr: true,
                        require_auth: true,
                    },
                ),
            ]
            .into(),
            backends: [(
                "http".into(),
                Backend {
                    max_in_flight: std::num::NonZeroUsize::new(2).unwrap(),
                    kind: BackendKind::Fetch {
                        service: "http".into(),
                        method: "request".into(),
                        upstream: Upstream::Http {
                            silence_timeout_seconds: None,
                            plain_http_hosts: vec![],
                            allowed_hosts: vec!["localhost".into()],
                            allow_private_addresses: true,
                            credentials: vec![hellas_providers::HttpCredentialConfig {
                                trust_roots: roots,
                                origin: https.origin.clone(),
                                header_name: "authorization".into(),
                                source: hellas_providers::HttpSecretConfig::bearer(
                                    "fixture-key".into(),
                                ),
                            }],
                            resource: None,
                        },
                    },
                },
            )]
            .into(),
            resources: vec![hellas_sdk::daemon_config::Resource {
                name: "glm".into(),
                backend: "http".into(),
                resource: hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(
                    b"test resource",
                )),
                account,
                config_change: Default::default(),
                rates: None,
                max_job_millis: 10_000.try_into().unwrap(),
                kind: hellas_sdk::daemon_config::ResourceKind::Http { http },
            }],
            machine: Some(ConfiguredBudget {
                max_in_flight: 2.try_into().unwrap(),
                limits: vec![],
            }),
            budgets: vec![(
                account,
                ConfiguredBudget {
                    max_in_flight: 256.try_into().unwrap(),
                    limits: vec![],
                },
            )],
            ..Default::default()
        };
        let mut resource = document.resources[0]
            .fetch_policy(&document.backends["http"])
            .unwrap();
        if let Some(evaluator) = compute {
            use hellas_rpc::protocol::invocation::{Admission, policy::Match};
            let rule = Match {
                evaluator: Some(evaluator.into()),
                ..Default::default()
            };
            resource.invocation_policy.admissions = vec![Admission::Compute(rule.clone())];
            resource.backend_evaluator = Some(evaluator.into());
            document.backends.get_mut("http").unwrap().kind = BackendKind::Local {
                evaluator: Some(evaluator.into()),
                content: vec![],
            };
            let model = Path::new(env!("CARGO_MANIFEST_DIR"));
            let model = model.join("../client/src/model/package/mini-qwen3.gguf");
            document.resources[0].kind = hellas_sdk::daemon_config::ResourceKind::Model {
                package: model.canonicalize().unwrap().into(),
                rules: Some(vec![rule]),
            };
        }
        let (echo, secrets) = document.redacted();
        coordinator
            .configure(
                &caller,
                root_grant,
                hellas_authority::model::grant::configuration::ConfigurationDocument {
                    revision: hellas_admission::Revision(0),
                    document: serde_json::to_string(&echo).unwrap(),
                    secrets,
                },
                &NodeConfiguration::new(
                    document.machine.clone(),
                    document.budgets.iter().cloned().collect(),
                    vec![resource],
                )
                .unwrap(),
            )
            .await
            .unwrap();
        coordinator.close().await;
        drop(coordinator);
        let serve = vec![
            "serve",
            #[cfg(feature = "otel")]
            "--metrics-port",
            #[cfg(feature = "otel")]
            "0",
        ];
        let mut node = provider.spawn(&serve, "provider.log");
        node.wait_for("Daemon ready;").await;
        #[cfg(feature = "otel")]
        let metrics = node
            .wait_for("prometheus metrics server listening on ")
            .await;
        let offer = root.join("offer");
        let id = GrantId([9; 16]);
        for definition in common_node::budgets(
            common_node::POOL,
            grantee,
            match compute {
                None => vec![Limit::new(Meter::OutputTokens, Window::Total, 20)],
                // A program's tokens are unknown before it runs.
                Some(_) => vec![],
            },
            1,
        )
        .into_iter()
        // The grant config owns the account.
        .filter(|definition| !matches!(definition.node, BudgetNode::Account(_)))
        {
            admin(
                &provider,
                &provider_profile,
                &socket,
                WorkControlCommand::ConfigureBudget { definition },
            )
            .await;
        }
        admin(
            &provider,
            &provider_profile,
            &socket,
            WorkControlCommand::Create {
                id,
                terms: terms(grantee),
            },
        )
        .await;
        let export = request_file(root, &WorkControlCommand::Offers { id: Some(id) });
        let exported_offer = provider
            .output(&[
                "admin",
                "--profile",
                string(&provider_profile),
                "--control-socket",
                string(&socket),
                "work",
                string(&export),
                "--offer-out",
                string(&offer),
            ])
            .await;
        assert!(exported_offer.status.success());
        let signed_offer = hellas_authority::model::grant::records::SignedOffer::decode(
            &std::fs::read(&offer).unwrap(),
            hellas_auth::authority::UnixMillis(0),
        )
        .unwrap();
        let work_profile = issue_work_profile(
            &provider,
            &provider_profile,
            &socket,
            root,
            grantee,
            &client.holder_file().await,
            id,
        )
        .await;
        OfferHost {
            directory,
            https,
            provider,
            client,
            node,
            #[cfg(feature = "otel")]
            metrics,
            socket,
            provider_profile,
            client_profile,
            provider_enrollment,
            reader,
            reader_grant,
            root_grant,
            signed_offer,
            work_profile,
            exported_offer,
        }
    }
    fn root(&self) -> &Path {
        self.directory.path()
    }
    /// A native node at `home` for the principal and device of `client`.
    pub(super) async fn native(&self, home: &Path) -> Node {
        let config = NodeConfig::from_identity(
            &hellas_sdk::identity::load_existing(&self.client.identity).unwrap(),
            Some(&hellas_kernel::SoftPasskey::from_secret_scalar(FRIEND_PASSKEY).unwrap()),
            &StoreLocation::for_test(home),
            &hellas_chain::genesis::ChainProfile::known(hellas_chain::genesis::Chain::Devnet),
            hellas_channel::test_support::context(),
        );
        Node::open(config.unwrap()).await.unwrap()
    }
    pub(super) async fn target(&self, node: &Node, access: &Path) -> Target {
        let spec = TargetSpec::Access {
            file: access.to_owned(),
            provider: None,
            assurance: Default::default(),
            apple_policy: Default::default(),
            resource: None,
        };
        node.resolve(spec).await.unwrap()
    }
    pub(super) async fn access(&self) -> PathBuf {
        access_file(
            &self.client,
            &self.signed_offer,
            &self.work_profile,
            &self.root().join("friend.access"),
        )
        .await
    }
    async fn gateway(&self) -> Gateway {
        let access = self.access().await;
        self.client
            .run(&["pair", string(&access), "--name", "provider"])
            .await;
        let (process, address, token) = self
            .client
            .gateway(&["m@provider".into()], "gateway.log")
            .await;
        #[cfg(feature = "otel")]
        let mut process = process;
        #[cfg(feature = "otel")]
        let metrics = process
            .wait_for("prometheus metrics server listening on ")
            .await;
        Gateway {
            process,
            #[cfg(feature = "otel")]
            metrics,
            url: format!("http://{address}/v1/chat/completions"),
            http: gateway_client(&token),
        }
    }
    pub(super) async fn stop(mut self) {
        self.node.stop().await;
    }
}
struct Gateway {
    process: Process,
    #[cfg(feature = "otel")]
    metrics: String,
    url: String,
    http: reqwest::Client,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offer_export_reports_the_provider_identity() {
    let host = OfferHost::start().await;
    let fingerprint = format!(
        "Provider enrollment: {}",
        host.provider_enrollment.content_id()
    );
    assert!(String::from_utf8_lossy(&host.exported_offer.stderr).contains(&fingerprint));
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_admin_uses_the_explicit_reader_profile() {
    let host = OfferHost::start().await;
    let OfferHost {
        provider,
        client,
        provider_profile,
        client_profile,
        socket,
        reader,
        reader_grant,
        root_grant,
        signed_offer,
        ..
    } = &host;
    let root = host.root();
    let direct = &signed_offer.offer().addresses[0];
    let provider_node = root.join("provider-enrollment");
    provider
        .run(&[
            "identity",
            "export-enrollment",
            "--out",
            string(&provider_node),
        ])
        .await;
    let list = root.join("list-work.json");
    std::fs::write(
        &list,
        serde_json::to_vec(&WorkControlCommand::List).unwrap(),
    )
    .unwrap();
    let remote = [
        "admin",
        "--profile",
        string(client_profile),
        "--node",
        string(&provider_node),
        "--address",
        direct,
        "work",
        string(&list),
    ];
    let command = request_file(
        root,
        &hellas_auth::authority::GrantCommand::Issue {
            authorization: *root_grant,
            id: *reader_grant,
            spec: reader.clone(),
        },
    );
    provider
        .run(&[
            "admin",
            "--profile",
            string(provider_profile),
            "--control-socket",
            string(socket),
            "grant",
            string(&command),
        ])
        .await;
    let WorkControlReply::Allowances(listed) =
        serde_json::from_str(&client.run(&remote).await).unwrap()
    else {
        panic!("allowance list")
    };
    assert_eq!(listed.len(), 1);
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approved_offer_streams_from_the_private_ca_upstream() {
    let host = OfferHost::start().await;
    let mut gateway = host.gateway().await;
    let before = host.https.calls.load(Ordering::SeqCst);
    let response = post(
        &gateway.http,
        &gateway.url,
        json!({"model":"m","messages":[],"stream":true}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let mut stream = response.bytes_stream();
    // The text streams before the upstream finishes.
    let mut streamed = String::new();
    while !streamed.contains("hello") {
        streamed.push_str(&String::from_utf8_lossy(
            &stream.next().await.unwrap().unwrap(),
        ));
    }
    host.https.finish.add_permits(1);
    while let Some(chunk) = stream.next().await {
        chunk.unwrap();
    }
    assert_eq!(host.https.calls.load(Ordering::SeqCst) - before, 1);
    gateway.process.stop().await;
    host.stop().await;
}

/// A grant declared as a backend serves `MODEL@BACKEND`, with no paired contact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declared_grant_backend_serves_its_offered_model() {
    let host = OfferHost::start().await;
    let access = std::fs::read(host.access().await).unwrap();
    let config = host.root().join("grant-gateway.toml");
    std::fs::write(
        &config,
        toml::to_string(&json!({
            "models": ["m@friend"],
            "listeners": {"api": {"kind": "http", "bind": "127.0.0.1:0"}},
            "backends": {"friend": {"kind": "grant", "max_in_flight": 2, "access": STANDARD.encode(access)}},
        }))
        .unwrap(),
    )
    .unwrap();
    let mut process = host.client.spawn(
        &[
            "gateway",
            "--config",
            string(&config),
            "--wrap",
            "sh",
            "--",
            "-c",
            "printf 'gateway listening on %s\\n' \"$ANTHROPIC_BASE_URL\"; printf 'gateway token %s\\n' \"$OPENAI_API_KEY\"; exec cat",
        ],
        "grant-gateway.log",
    );
    let url = process.wait_for("gateway listening on ").await;
    let token = process.wait_for("gateway token ").await;
    assert!(!host.client.home.join("nodes").exists());
    // The gateway always streams from the seller; let the stream finish.
    host.https.finish.add_permits(1);
    let response = post(
        &gateway_client(&token),
        &format!("{url}/v1/chat/completions"),
        json!({"model":"m","messages":[]}),
    )
    .await;
    let log = process.log.clone();
    let body = assert_http_response(response, reqwest::StatusCode::OK, &[&log], &host.https).await;
    assert!(body.contains("hello"), "{body}");
    process.stop().await;
    host.stop().await;
}

/// A client that disconnects mid-stream no longer wants the result: the
/// gateway cancels the grant job, the seller's executor stops, and its
/// upstream request is closed rather than held to the end. With one slot, the
/// next request runs only because the cancelled one released it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disconnected_client_cancels_the_sellers_upstream_request() {
    let host = OfferHost::start().await;
    let access = std::fs::read(host.access().await).unwrap();
    let config = host.root().join("grant-gateway.toml");
    std::fs::write(
        &config,
        toml::to_string(&json!({
            "models": ["m@friend"],
            "listeners": {"api": {"kind": "http", "bind": "127.0.0.1:0"}},
            "backends": {"friend": {"kind": "grant", "max_in_flight": 1, "access": STANDARD.encode(access)}},
        }))
        .unwrap(),
    )
    .unwrap();
    let mut process = host.client.spawn(
        &[
            "gateway",
            "--config",
            string(&config),
            "--wrap",
            "sh",
            "--",
            "-c",
            "printf 'gateway listening on %s\\n' \"$ANTHROPIC_BASE_URL\"; printf 'gateway token %s\\n' \"$OPENAI_API_KEY\"; exec cat",
        ],
        "cancel-gateway.log",
    );
    let url = process.wait_for("gateway listening on ").await;
    let token = process.wait_for("gateway token ").await;
    let client = gateway_client(&token);
    let chat = format!("{url}/v1/chat/completions");
    let request = json!({"model":"m","messages":[],"stream":true});
    // The upstream sends its head and first event, then holds the rest.
    let response = post(&client, &chat, request.clone()).await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let context = hellas_channel::test_support::context();
    let dropped = context.current();
    drop(response);
    // Without a cancellation the job would still end, at the allowance's
    // five-second job limit; the cancellation closes the upstream far sooner.
    tokio::select! {
        () = host.https.aborted.notified() => {}
        () = context.sleep(Duration::from_secs(30)) => {
            panic!(
                "the upstream request outlived its client:\n{}",
                std::fs::read_to_string(&process.log).unwrap()
            )
        }
    }
    let waited = context.current().duration_since(dropped).unwrap();
    assert!(
        waited < Duration::from_secs(3),
        "the upstream closed only after {waited:?}, at the job's own limit"
    );
    assert_eq!(host.https.calls.load(Ordering::SeqCst), 1);
    // The slot is released once the seller confirms the cancellation, which
    // races the upstream's close; a slot held to the terminal would free only
    // at the job's limit.
    let deadline = dropped + Duration::from_secs(3);
    let body = loop {
        host.https.finish.add_permits(1);
        let response = post(&client, &chat, request.clone()).await;
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE
            && context.current() < deadline
        {
            host.https.finish.forget_permits(1);
            context.sleep(Duration::from_millis(50)).await;
            continue;
        }
        let log = process.log.clone();
        break assert_http_response(response, reqwest::StatusCode::OK, &[&log], &host.https).await;
    };
    assert!(body.contains("hello"), "{body}");
    assert_eq!(host.https.calls.load(Ordering::SeqCst), 2);
    process.stop().await;
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn generic_fetch_through_a_grant_uses_the_provider_sealed_credential_without_client_input() {
    let mut host = OfferHost::start().await;
    let access = host.access().await;
    let bundle = std::fs::read(&access).unwrap();
    assert!(
        !bundle
            .windows(b"fixture-key".len())
            .any(|bytes| bytes == b"fixture-key")
    );
    let root = host.root().join("upstream.der");
    std::fs::write(&root, STANDARD.decode(&host.https.root_der).unwrap()).unwrap();
    let body = host.root().join("request.json");
    std::fs::write(
        &body,
        json!({"model":"m","messages":[],"max_tokens":8,"stream":false}).to_string(),
    )
    .unwrap();
    let url = format!("{}/v1/chat/completions", host.https.origin);
    let data = format!("@{}", body.display());
    let hint = format!(
        "{}=https://example.test/unrelated",
        hellas_rpc::ContentId::hash(b"outside this Fetch closure"),
    );
    let arguments = vec![
        "fetch",
        &url,
        "--contract",
        "http",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "--data",
        &data,
        "--tls-root",
        string(&root),
        "--max-response-bytes",
        "65536",
        "--source-hint",
        &hint,
        "--access",
        string(&access),
        "--require-apple-app-id",
        "2F53L9ZR3N.ai.test",
    ];
    let mut caller_credential = arguments.clone();
    caller_credential.extend(["-H", "Authorization: Bearer caller-secret"]);
    let refused = host.client.output(&caller_credential).await;
    assert!(!refused.status.success());
    // The seller's credential header is replaced, never caller-set.
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("header policy"), "{stderr}");
    let mut attested = arguments.clone();
    attested.extend(["--assurance", "apple-app-attest"]);
    let refused = host.client.output(&attested).await;
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("Apple App Attest assurance requires a Secure Enclave provider root"),
        "{stderr}"
    );
    assert_eq!(host.https.calls.load(Ordering::SeqCst), 0);
    // A helper that cannot say what it will run stops before running it: first
    // when it saves the job, then when it finds the job saved.
    let saved = || {
        let chains = std::fs::read_dir(host.client.home.join("chains"));
        let mut requests = chains.into_iter().flatten().flat_map(|chain| {
            std::fs::read_dir(chain.unwrap().path().join("client/jobs/requests"))
                .into_iter()
                .flatten()
        });
        requests.any(|file| file.unwrap().path().extension().is_none())
    };
    let context = hellas_channel::test_support::context();
    let (_reader, mut fresh) = host.client.stuck(&arguments);
    while !saved() {
        assert!(fresh.try_wait().unwrap().is_none());
        context.sleep(Duration::from_millis(20)).await;
    }
    unsafe {
        libc::kill(fresh.id().unwrap() as i32, libc::SIGINT);
    }
    assert_eq!(fresh.wait().await.unwrap().code(), Some(1));
    let mut limited = arguments.clone();
    limited.extend(["--timeout", "3s"]);
    let (_reader, mut retried) = host.client.stuck(&limited);
    assert_eq!(retried.wait().await.unwrap().code(), Some(1));
    assert_eq!(host.https.calls.load(Ordering::SeqCst), 0);
    // A result its reader could not keep is handed over again by the same
    // command, without the provider.
    let missing = host.root().join("missing/reply.json");
    let mut unsaved = arguments.clone();
    unsaved.extend(["--output", string(&missing)]);
    assert!(!host.client.output(&unsaved).await.status.success());
    assert_eq!(host.https.calls.load(Ordering::SeqCst), 1);
    host.node.stop().await;
    let result: Value = serde_json::from_str(&host.client.run(&arguments).await).unwrap();
    assert_eq!(result["choices"][0]["message"]["content"], "hello");
    assert_eq!(host.https.calls.load(Ordering::SeqCst), 1);
}

/// The CLI, the gateway daemon and a native node each run one priced job under
/// one grant: the answer is the same and nobody pays. Native recovery then
/// finishes what a killed CLI left, and Ctrl-C stops what is still running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_daemon_and_native_calls_agree_under_one_grant() {
    use hellas_client::fetch::{FetchProduct, ResponseCap, fetch_job};
    use hellas_sdk::node::{Payment, Terminal};

    let host = OfferHost::start().await;
    // The gateway's own copy of the access file it paired.
    let access = host.root().join("friend.access");
    let calls = || host.https.calls.load(Ordering::SeqCst);
    let context = hellas_channel::test_support::context();
    let body = |stream| json!({"model":"m","messages":[],"max_tokens":8,"stream":stream});
    let job = |body: Value| {
        let request = hellas_fetch::http::HttpFetchRequest {
            url: format!("{}/v1/chat/completions", host.https.origin),
            method: "POST".into(),
            headers: [("content-type".into(), "application/json".into())].into(),
            body_base64: STANDARD.encode(body.to_string()),
            tls: Some(hellas_fetch::HttpTls {
                roots: hellas_fetch::HttpTrustRoots::Certificates {
                    der_base64: vec![host.https.root_der.clone()],
                },
                spki_sha256: vec![],
            }),
            max_response_bytes: 65536,
        };
        fetch_job(
            &host.signed_offer.offer().grant.policies[0].invocation_policy,
            &hellas_rpc::FetchContract::http().unwrap(),
            request,
            FetchProduct::Any,
            ResponseCap::Given,
            20,
            Default::default(),
        )
        .unwrap()
    };
    let native = async |home: &Path| {
        let node = host.native(home).await;
        let target = host.target(&node, &access).await;
        (node, target)
    };
    let select = async |node: &Node, target: &Target, job: &hellas_sdk::job::Job| {
        let Target::Grant(grant) = target else {
            unreachable!()
        };
        node.select_grant(grant, job, None).await.unwrap()
    };

    let mut gateway = host.gateway().await;
    let response = post(&gateway.http, &gateway.url, body(false)).await;
    let log = gateway.process.log.clone();
    let response =
        assert_http_response(response, reqwest::StatusCode::OK, &[&log], &host.https).await;
    let answer: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(answer["choices"][0]["message"]["content"], "hello");
    assert_eq!(calls(), 1);
    gateway.process.stop().await;

    let priced = job(body(false));
    let folder = host.root().join("priced");
    priced.save(&folder).await.unwrap();
    let saved = host.root().join("result");
    let transact = ["transact", "--access", string(&access), "--job"];
    let mut args = transact.to_vec();
    args.extend([string(&folder), "--output", string(&saved)]);
    let shown = host.client.run(&args).await;
    assert!(
        shown.contains("granted") && !shown.contains("paid"),
        "{shown}"
    );
    let receipt = std::fs::read(saved.join("result.json")).unwrap();
    let receipt: Value = serde_json::from_slice(&receipt).unwrap();
    assert_eq!((receipt.get("paid"), receipt.get("channel")), (None, None));
    let output = std::fs::read(saved.join("output-0000")).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&output).unwrap(), answer);
    assert_eq!(calls(), 2);

    let reply = |completed: &hellas_sdk::node::Completed| {
        let events = hellas_rpc::protocol::invocation::fetch::http_events(&completed.output);
        let mut body = Vec::new();
        for event in events.unwrap() {
            if let hellas_fetch::http::HttpResponseEvent::Body { base64 } = event.unwrap() {
                body.extend(hellas_fetch::http::decode_base64(&base64).unwrap());
            }
        }
        body
    };
    let (node, target) = native(&host.root().join("native")).await;
    let id = select(&node, &target, &priced).await;
    let mut operation = node.submit(id, target, priced).await.unwrap();
    let done = operation.result().await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&reply(&done)).unwrap(),
        answer
    );
    assert!(done.paid.is_none());
    let facts = node.operation(id).await.unwrap().unwrap();
    assert_eq!(facts.payment, Payment::NotApplicable);
    assert!(node.retained_channels(None).await.unwrap().is_empty());
    assert_eq!(calls(), 3);
    node.shutdown().await.unwrap();

    // Work whose CLI could not keep the answer is recovered by its ID.
    let unkept = job(json!({"model":"m","messages":[1],"max_tokens":8,"stream":false}));
    let folder = host.root().join("unkept");
    unkept.save(&folder).await.unwrap();
    let mut args = transact.to_vec();
    args.extend([string(&folder), "--output", string(&access)]);
    assert!(!host.client.output(&args).await.status.success());
    // A reader that stops draining holds the command past neither its deadline
    // nor Ctrl-C, even when it reads the errors too.
    for timeout in [true, false] {
        let evidence = host.root().join(format!("stuck-{timeout}"));
        let mut args = transact.to_vec();
        args.extend([string(&folder), "--output", string(&evidence)]);
        if timeout {
            args.extend(["--timeout", "3s"]);
        }
        let (_reader, mut cli) = host.client.stuck(&args);
        while !timeout && !evidence.join("result.json").exists() {
            assert!(cli.try_wait().unwrap().is_none());
            context.sleep(Duration::from_millis(20)).await;
        }
        if !timeout {
            unsafe {
                libc::kill(cli.id().unwrap() as i32, libc::SIGINT);
            }
        }
        assert_eq!(cli.wait().await.unwrap().code(), Some(1));
        assert!(evidence.join("result.json").exists());
    }
    let (node, target) = native(&host.client.home).await;
    let id = select(&node, &target, &unkept).await;
    let facts = node.recover(id).await.unwrap();
    assert_eq!(
        (facts.terminal, facts.reported),
        (Terminal::Verified, false)
    );
    let mut resumed = node.resume_with(id, unkept).await.unwrap();
    let kept = reply(&resumed.result().await.unwrap());
    assert_eq!(serde_json::from_slice::<Value>(&kept).unwrap(), answer);
    resumed.report_delivered().await.unwrap();
    assert!(node.operation(id).await.unwrap().unwrap().reported);
    drop(resumed);
    node.shutdown().await.unwrap();
    assert_eq!(calls(), 4);

    // The upstream holds a streamed reply until Ctrl-C reaches it.
    let held = job(json!({
        "model":"m","messages":[],"max_tokens":8,"stream":true,
        "stream_options":{"include_usage":true},
    }));
    let folder = host.root().join("held");
    held.save(&folder).await.unwrap();
    let mut args = transact.to_vec();
    args.push(string(&folder));
    let mut cli = host.client.spawn(&args, "held.log");
    while calls() == 4 {
        let exited = cli.child.try_wait().unwrap();
        assert!(
            exited.is_none(),
            "{}",
            std::fs::read_to_string(&cli.log).unwrap()
        );
        context.sleep(Duration::from_millis(20)).await;
    }
    unsafe {
        libc::kill(cli.child.id().unwrap() as i32, libc::SIGINT);
    }
    host.https.aborted.notified().await;
    assert_eq!(cli.child.wait().await.unwrap().code(), Some(1));
    let (node, target) = native(&host.client.home).await;
    let id = select(&node, &target, &held).await;
    let facts = node.recover(id).await.unwrap();
    assert!(!facts.result_available && !facts.reported);
    node.shutdown().await.unwrap();
    assert_eq!(calls(), 5);
    host.stop().await;
}

#[cfg(feature = "otel")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_scrape_observes_gateway_and_serve_work() {
    let (collector, endpoint, mut exports) = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/v1/metrics", listener.local_addr().unwrap());
        let (send, receive) = tokio::sync::mpsc::unbounded_channel();
        let app = axum::Router::new().route(
            "/v1/metrics",
            axum::routing::post(move |body: axum::body::Bytes| {
                let send = send.clone();
                async move {
                    send.send(body).unwrap();
                    (
                        [("content-type", "application/x-protobuf")],
                        Vec::<u8>::new(),
                    )
                }
            }),
        );
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (task, endpoint, receive)
    };
    let host = OfferHost::start_with_metrics(Some(endpoint), Some("0.0.0.0".into())).await;
    let mut gateway = host.gateway().await;
    let http = reqwest::Client::new();
    for url in [&gateway.metrics, &host.metrics] {
        assert!(
            url.starts_with("http://0.0.0.0:"),
            "explicit bind address was ignored: {url}"
        );
    }
    let gateway_metrics = gateway.metrics.replace("0.0.0.0", "127.0.0.1");
    let serve_metrics = host.metrics.replace("0.0.0.0", "127.0.0.1");
    for url in [&gateway_metrics, &serve_metrics] {
        let body = http.get(url).send().await.unwrap().text().await.unwrap();
        assert!(
            !body.contains("hellas_gateway_http_requests_total{"),
            "{body}"
        );
        assert!(
            !body.contains("hellas_execution_executions_completed_total{"),
            "{body}"
        );
    }
    for count in 1..=2 {
        host.https.finish.add_permits(1);
        let response = post(
            &gateway.http,
            &gateway.url,
            json!({"model":"m","messages":[],"stream":false}),
        )
        .await;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        response.bytes().await.unwrap();
        for (url, names) in [
            (
                &gateway_metrics,
                vec![
                    "hellas_gateway_http_requests_total",
                    "hellas_gateway_http_duration_seconds_count",
                ],
            ),
            (
                &serve_metrics,
                vec![
                    "hellas_execution_executions_started_total",
                    "hellas_execution_executions_completed_total",
                ],
            ),
        ] {
            let response = http.get(url).send().await.unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            assert_eq!(
                response.headers()["content-type"],
                "text/plain; version=0.0.4; charset=utf-8"
            );
            let body = response.text().await.unwrap();
            for name in names {
                assert!(
                    body.lines()
                        .any(|line| line.starts_with(&format!("{name}{{"))
                            && line.ends_with(&format!(" {count}"))),
                    "missing {name}={count}: {body}"
                );
            }
            {
                assert!(
                    body.lines()
                        .any(|line| line.starts_with("endpoint_net_report_reports_total ")),
                    "{body}"
                );
                assert!(
                    body.contains("# TYPE endpoint_net_report_reports_total counter\n"),
                    "{body}"
                );
            }
            assert!(
                !body.contains("# EOF"),
                "Prometheus text has no OpenMetrics terminator"
            );
        }
    }
    gateway.process.stop().await;
    host.stop().await;
    {
        // Check the real protobuf push stream, after shutdown has flushed both
        // providers, as well as the two pulls above.
        let mut names = vec![
            b"hellas.gateway.http.requests".as_slice(),
            b"hellas.execution.executions_completed".as_slice(),
        ];
        async {
            while !names.is_empty() {
                let body = exports.recv().await.unwrap();
                names.retain(|name| !body.windows(name.len()).any(|window| window == *name));
            }
        }
        .await;
        collector.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restricted_administrator_can_share_and_renew() {
    use hellas_auth::authority as auth;
    let host = OfferHost::start().await;
    let root = host.root();
    let authority = hellas_client::grant::profile::ClientProfile::load(&host.provider_profile)
        .unwrap()
        .authority;
    let administrator = Cli::new(root, "sharing-admin", AGENT_PASSKEY);
    administrator.run(&["identity", "init"]).await;
    let authorization = GrantId([0x31; 16]);
    let now = hellas_channel::test_support::now();
    let machine = hellas_authority::node::machine_resource(authority);
    let scope = auth::GrantSpec {
        authority,
        subject: administrator.principal(),
        permissions: [
            (
                hellas_authority::work_store::grant::WORK_ALLOWANCE_READ,
                machine,
            ),
            (
                hellas_authority::work_store::grant::WORK_BUDGET_CONFIGURE,
                machine,
            ),
            (
                hellas_authority::work_store::grant::WORK_ALLOWANCE_CONFIGURE,
                machine,
            ),
            (
                hellas_authority::work_store::grant::WORK_OFFER_EXPORT,
                machine,
            ),
            (auth::GRANT_ISSUE, authority.resource()),
            (auth::GRANT_ADMINISTER, authority.resource()),
            (auth::CREDENTIAL_ISSUE, authority.resource()),
        ]
        .into_iter()
        .map(|(operation, resource)| auth::Permission {
            operation: auth::OperationId::new(operation).unwrap(),
            resource,
        })
        .collect(),
        not_before: now,
        expires: auth::UnixMillis(now.0 + 600_000),
        delegation_depth: 0,
        issuance: Some(auth::IssuanceCeiling {
            operations: [
                auth::OperationId::new(hellas_authority::grant_service::WORK_EXECUTE).unwrap(),
            ]
            .into(),
            resources: auth::CeilingResources::Authority,
            max_validity_ms: 600_000,
            max_delegation_depth: 0,
        }),
    };
    let command = request_file(
        root,
        &auth::GrantCommand::Issue {
            authorization: host.root_grant,
            id: authorization,
            spec: scope.clone(),
        },
    );
    host.provider
        .run(&[
            "admin",
            "--profile",
            string(&host.provider_profile),
            "--control-socket",
            string(&host.socket),
            "grant",
            string(&command),
        ])
        .await;
    let scope_file = root.join("sharing-admin-scope.json");
    std::fs::write(&scope_file, serde_json::to_vec(&scope).unwrap()).unwrap();
    let credential_file = root.join("sharing-admin.credential");
    host.provider
        .run(&[
            "admin",
            "--profile",
            string(&host.provider_profile),
            "--control-socket",
            string(&host.socket),
            "issue-credential",
            "--scope",
            string(&scope_file),
            "--holder",
            string(&administrator.holder_file().await),
            "--credential-out",
            string(&credential_file),
        ])
        .await;
    let secret = hellas_client::grant::profile::read_credential(&credential_file).unwrap();
    let location = StoreLocation::for_test(&host.provider.home);
    let administrator_profile = profile(
        &location.child("provider"),
        "sharing-admin-control",
        authority,
        authorization,
        &secret,
    );
    let query = request_file(root, &auth::InspectionQuery::Grant { id: authorization });
    let own = administrator
        .output(&[
            "admin",
            "--profile",
            string(&administrator_profile),
            "--control-socket",
            string(&host.socket),
            "inspect",
            string(&query),
        ])
        .await;
    assert!(
        !own.status.success(),
        "an execution-only ceiling must not expose the administrative assignment"
    );
    assert!(
        String::from_utf8_lossy(&own.stderr).contains("authorization failed"),
        "{}",
        String::from_utf8_lossy(&own.stderr)
    );
    let query = request_file(root, &auth::InspectionQuery::Grants { after: None });
    let visible: auth::AuthorityInspection = serde_json::from_str(
        &administrator
            .run(&[
                "admin",
                "--profile",
                string(&administrator_profile),
                "--control-socket",
                string(&host.socket),
                "inspect",
                string(&query),
            ])
            .await,
    )
    .unwrap();
    assert_eq!(visible.authority, authority);
    let auth::InspectionRecords::Grants { records, .. } = visible.records else {
        panic!()
    };
    assert!(!records.iter().any(|grant| grant.id() == authorization));

    let contact = std::fs::read_to_string(root.join("contact")).unwrap();
    let share = async |out: &Path, expires: &str| {
        let output = administrator
            .run(&[
                "share",
                "--profile",
                string(&administrator_profile),
                "--control-socket",
                string(&host.socket),
                "--to",
                &contact,
                "--resource",
                "glm",
                "--limit",
                "requests:total:100",
                "--requests-per-day",
                "1000",
                "--input-tokens-per-day",
                "100000",
                "--cached-input-tokens-per-day",
                "1000000",
                "--cache-write-tokens-per-day",
                "100000",
                "--max-job",
                "5s",
                "--expires",
                expires,
                "--out",
                string(out),
            ])
            .await;
        serde_json::from_str::<Value>(&output).unwrap()
    };
    let auth::CredentialHolder::Node(holder) = host.client.holder().await else {
        panic!()
    };
    let load = |file: &Path| {
        hellas_client::grant::access_bundle::AccessBundle::load(
            file,
            &host.client.principal(),
            &holder,
        )
        .unwrap()
    };
    let first_file = root.join("restricted.access");
    let first = share(&first_file, "5m").await;
    assert_eq!(
        load(&first_file).offers[0].offer().grant.policies[0].name,
        "glm"
    );
    let renewed_file = root.join("restricted-renewed.access");
    let renewed = share(&renewed_file, "6m").await;
    for field in ["pool", "allowance", "grant"] {
        assert_eq!(first[field], renewed[field]);
    }
    assert!(renewed["expires"].as_u64().unwrap() > first["expires"].as_u64().unwrap());
    assert_ne!(first["credential_id"], renewed["credential_id"]);
    let installed = load(&renewed_file);
    assert_eq!(
        installed.credential.id().to_string(),
        renewed["credential_id"]
    );
    assert_eq!(installed.authorization.to_string(), renewed["grant"]);
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_access_bundle_shares_allowances_with_one_contact_device() {
    use hellas_auth::authority as auth;
    let host = OfferHost::start().await;
    let root_path = host.root().to_path_buf();
    let root = root_path.as_path();
    let authority = hellas_client::grant::profile::ClientProfile::load(&host.provider_profile)
        .unwrap()
        .authority;
    let bundle = root.join("client.access");
    let export = |resource: String,
                  out: PathBuf,
                  contact: String,
                  limit: &'static str,
                  max_job: &'static str| {
        let (provider, profile, socket) = (
            &host.provider,
            host.provider_profile.clone(),
            host.socket.clone(),
        );
        async move {
            provider
                .output(&[
                    "share",
                    "--knowingly-unsafe",
                    "--profile",
                    string(&profile),
                    "--control-socket",
                    string(&socket),
                    "--to",
                    &contact,
                    "--resource",
                    &resource,
                    "--limit",
                    limit,
                    "--requests-per-day",
                    "1000",
                    "--input-tokens-per-day",
                    "100000",
                    "--cached-input-tokens-per-day",
                    "1000000",
                    "--cache-write-tokens-per-day",
                    "100000",
                    "--max-job",
                    max_job,
                    "--expires",
                    "5m",
                    "--out",
                    string(&out),
                ])
                .await
        }
    };
    let refused = export(
        "missing".into(),
        root.join("refused.access"),
        host.client.contact().await,
        "requests:total:100",
        "5s",
    )
    .await;
    assert!(!refused.status.success());
    assert!(!root.join("refused.access").exists());
    let client_contact = host.client.contact().await;
    let exported = export(
        "glm".into(),
        bundle.clone(),
        client_contact.clone(),
        "requests:total:100",
        "5s",
    )
    .await;
    assert!(
        exported.status.success(),
        "{}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let shared: Value = serde_json::from_slice(&exported.stdout).unwrap();
    let allowance: GrantId = shared["allowance"].as_str().unwrap().parse().unwrap();
    let grant: GrantId = shared["grant"].as_str().unwrap().parse().unwrap();
    assert_eq!(shared["authority"], authority.to_string());
    assert_eq!(shared["subject"], host.client.principal().to_string());
    let inspect = |query| {
        let path = request_file(root, &query);
        let host = &host;
        async move {
            serde_json::from_str::<auth::AuthorityInspection>(
                &host
                    .provider
                    .run(&[
                        "admin",
                        "--profile",
                        string(&host.provider_profile),
                        "--control-socket",
                        string(&host.socket),
                        "inspect",
                        string(&path),
                    ])
                    .await,
            )
            .unwrap()
        }
    };
    let grant_before = inspect(auth::InspectionQuery::Grant { id: grant }).await;
    let unchanged = export(
        "glm".into(),
        root.join("unchanged.access"),
        client_contact.clone(),
        "requests:total:100",
        "5s",
    )
    .await;
    assert!(
        unchanged.status.success(),
        "{}",
        String::from_utf8_lossy(&unchanged.stderr)
    );
    let repeated: Value = serde_json::from_slice(&unchanged.stdout).unwrap();
    for field in ["pool", "allowance", "grant", "expires"] {
        assert_eq!(shared[field], repeated[field]);
    }
    let grant_after = inspect(auth::InspectionQuery::Grant { id: grant }).await;
    let auth::InspectionRecords::Grants {
        records: before, ..
    } = grant_before.records
    else {
        panic!()
    };
    let auth::InspectionRecords::Grants { records: after, .. } = grant_after.records else {
        panic!()
    };
    assert_eq!(
        before, after,
        "an unchanged share does not revise the grant"
    );
    let WorkControlReply::Status {
        allowance: current, ..
    } = admin(
        &host.provider,
        &host.provider_profile,
        &host.socket,
        WorkControlCommand::Inspect { id: allowance },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(current.revision, hellas_admission::Revision(1));
    // Resume after the allowance was paused, and revise limits and max job on
    // the same identifiers rather than creating fresh counters.
    admin(
        &host.provider,
        &host.provider_profile,
        &host.socket,
        WorkControlCommand::Revise {
            id: allowance,
            expected_revision: current.revision,
            terms: AllowanceTerms {
                policies: current.policies.clone(),
                budget: current.budget,
                max_job_millis: std::num::NonZeroU64::new(5000).unwrap(),
                enabled: false,
                allow_account_backed: true,
            },
        },
    )
    .await;
    let revised = export(
        "glm".into(),
        root.join("revised.access"),
        client_contact.clone(),
        "requests:total:101",
        "6s",
    )
    .await;
    assert!(
        revised.status.success(),
        "{}",
        String::from_utf8_lossy(&revised.stderr)
    );
    let revised: Value = serde_json::from_slice(&revised.stdout).unwrap();
    for field in ["pool", "allowance", "grant"] {
        assert_eq!(shared[field], revised[field]);
    }
    let WorkControlReply::Status {
        allowance: current, ..
    } = admin(
        &host.provider,
        &host.provider_profile,
        &host.socket,
        WorkControlCommand::Inspect { id: allowance },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(current.revision, hellas_admission::Revision(3));
    let WorkControlReply::Budget { definition, .. } = admin(
        &host.provider,
        &host.provider_profile,
        &host.socket,
        WorkControlCommand::InspectBudget {
            node: current.budget,
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(definition.revision, hellas_admission::Revision(2));
    let total = definition
        .limits
        .iter()
        .find(|limit| limit.window == hellas_authority::model::grant::budget::Window::Total)
        .unwrap();
    assert_eq!(total.amount, 101);
    // An existing output is never replaced, even when the rest is resumable.
    assert!(
        !export(
            "glm".into(),
            bundle.clone(),
            client_contact,
            "requests:total:101",
            "6s"
        )
        .await
        .status
        .success()
    );
    let other_device = Cli::new(root, "client-laptop", FRIEND_PASSKEY);
    // A second device gets its own credential on the same share. The first
    // device's original credential must continue to execute below.
    let laptop = export(
        "glm".into(),
        root.join("laptop.access"),
        other_device.contact().await,
        "requests:total:101",
        "6s",
    )
    .await;
    assert!(
        laptop.status.success(),
        "{}",
        String::from_utf8_lossy(&laptop.stderr)
    );
    let laptop: Value = serde_json::from_slice(&laptop.stdout).unwrap();
    assert_eq!(laptop["grant"], shared["grant"]);
    assert_eq!(laptop["allowance"], shared["allowance"]);
    assert_ne!(laptop["credential_id"], shared["credential_id"]);
    let auth::CredentialHolder::Node(holder) = host.client.holder().await else {
        panic!()
    };
    let access = hellas_client::grant::access_bundle::AccessBundle::load(
        &bundle,
        &host.client.principal(),
        &holder,
    )
    .unwrap();
    assert_eq!(access.offers[0].offer().grant.policies[0].name, "glm");
    assert_eq!(access.offers[0].offer().grant.id, allowance);
    // The access file works directly through the CLI, without an HTTP
    // gateway or any chain funding. Retry must not consume it twice.
    let request = hellas_fetch::http::HttpFetchRequest {
        url: format!("{}/v1/chat/completions", host.https.origin),
        method: "POST".into(),
        headers: vec![("content-type".into(), "application/json".into())],
        body_base64: STANDARD.encode(br#"{"model":"m","messages":[],"max_tokens":8}"#),
        tls: Some(hellas_fetch::HttpTls {
            roots: hellas_fetch::HttpTrustRoots::Certificates {
                der_base64: vec![host.https.root_der.clone()],
            },
            spki_sha256: vec![],
        }),
        max_response_bytes: 65536,
    };
    let policy = &access.offers[0].offer().grant.policies[0];
    let job = hellas_sdk::job::Job::fetch(
        hellas_rpc::fetch::FetchTarget::Resource {
            resource: policy.resource,
            operation: policy.http().unwrap().route(&request).unwrap().0,
        },
        20,
        hellas_rpc::FetchContract::http().unwrap(),
        "http".into(),
        "request".into(),
        serde_json::to_vec(&request).unwrap(),
        hellas_rpc::Assurance::ProducerSigned,
    )
    .unwrap();
    let job_dir = root.join("grant-job");
    job.save(&job_dir).await.unwrap();
    let provider = shared["provider"].as_str().unwrap().to_owned();
    assert_eq!(
        provider,
        hellas_sdk::client::ProviderAddress::of(&host.provider_enrollment)
            .unwrap()
            .to_string()
    );
    let attempt = root.join("grant-attempt.json");
    let result_dir = root.join("grant-result");
    let args = [
        "transact",
        "--access",
        string(&bundle),
        "--attempt",
        string(&attempt),
        "--job",
        string(&job_dir),
        "--output",
        string(&result_dir),
    ];
    let wrong_provider = hellas_sdk::client::ProviderAddress {
        enrollment: hellas_rpc::ContentId::from_bytes([99; 32]),
        node: hellas_sdk::client::ProviderAddress::of(&host.provider_enrollment)
            .unwrap()
            .node,
    }
    .to_string();
    let mut refused = args.to_vec();
    refused.extend(["--provider", &wrong_provider]);
    assert!(!host.client.output(&refused).await.status.success());
    assert!(!attempt.exists());
    // Another device of the same principal cannot use the credential.
    let wrong = other_device.output(&args).await;
    assert!(!wrong.status.success());
    assert!(
        String::from_utf8_lossy(&wrong.stderr).contains("bound to another device"),
        "{}",
        String::from_utf8_lossy(&wrong.stderr)
    );
    assert_eq!(host.https.calls.load(Ordering::SeqCst), 0);
    for _ in 0..2 {
        host.client.run(&args).await;
        let metadata: Value =
            serde_json::from_slice(&std::fs::read(result_dir.join("result.json")).unwrap())
                .unwrap();
        assert_eq!(metadata["provider"], provider);
        assert!(metadata.get("paid").is_none());
        let response: Value =
            serde_json::from_slice(&std::fs::read(result_dir.join("output-0000")).unwrap())
                .unwrap();
        assert_eq!(response["choices"][0]["message"]["content"], "hello");
        assert_eq!(host.https.calls.load(Ordering::SeqCst), 1);
    }
    let mut changed_input = job.input().clone();
    let hellas_sdk::job::JobInput::Fetch { request, .. } = &mut changed_input else {
        unreachable!()
    };
    let mut changed_request: hellas_fetch::http::HttpFetchRequest =
        serde_json::from_slice(request).unwrap();
    changed_request.body_base64 = STANDARD.encode(br#"{"model":"m","messages":[],"max_tokens":7}"#);
    *request = serde_json::to_vec(&changed_request).unwrap();
    let changed_dir = root.join("changed-grant-job");
    hellas_sdk::job::Job::from_input(20, changed_input)
        .unwrap()
        .save(&changed_dir)
        .await
        .unwrap();
    let mut changed_args = args.to_vec();
    let at = changed_args.iter().position(|arg| *arg == "--job").unwrap();
    changed_args[at + 1] = string(&changed_dir);
    assert!(!host.client.output(&changed_args).await.status.success());
    assert_eq!(host.https.calls.load(Ordering::SeqCst), 1);
    host.client
        .run(&["pair", string(&bundle), "--name", "shared"])
        .await;
    let (mut gateway, address, token) = host
        .client
        .gateway(&["m@shared".into()], "bundle-gateway.log")
        .await;
    // The gateway always streams from the seller; let the stream finish.
    host.https.finish.add_permits(1);
    let response = post(
        &gateway_client(&token),
        &format!("http://{address}/v1/chat/completions"),
        json!({"model":"m","messages":[]}),
    )
    .await;
    assert_http_response(
        response,
        reqwest::StatusCode::OK,
        &[&gateway.log, &host.node.log],
        &host.https,
    )
    .await;
    gateway.stop().await;
    assert_eq!(host.https.calls.load(Ordering::SeqCst), 2);
    let next_attempt = root.join("next-grant-attempt.json");
    let mut next_args = args.to_vec();
    let at = next_args
        .iter()
        .position(|arg| *arg == "--attempt")
        .unwrap();
    next_args[at + 1] = string(&next_attempt);
    host.client.run(&next_args).await;
    assert_eq!(host.https.calls.load(Ordering::SeqCst), 3);
    host.stop().await;
}
