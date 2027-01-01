use super::*;

fn backend(kind: BackendKind) -> Backend {
    Backend {
        max_in_flight: NonZeroUsize::MIN,
        kind,
    }
}
fn local(evaluator: &str) -> Backend {
    backend(BackendKind::Local {
        evaluator: Some(evaluator.into()),
        content: vec![],
    })
}
fn info(id: &str, evaluator: &str) -> hellas_gateway::BackendInfo {
    hellas_gateway::BackendInfo {
        instance: 1,
        id: id.into(),
        evaluator: Some(evaluator.into()),
        max_in_flight: 1,
        in_flight: 0,
        down: false,
        error: None,
    }
}

/// A credentialed OpenAI-compatible upstream at `url`.
fn upstream(url: &str, key: &str) -> Upstream {
    Upstream::openai_http(url, hellas_providers::HttpSecretConfig::bearer(key.into())).unwrap()
}

#[test]
fn native_routes_and_resources_key_preparation_by_all_sources() {
    let route = serde_json::json!({
        "kind": "speech", "model": "english", "backends": ["gpu"],
        "target": {
            "kind": "native",
            "package": { "model": "/models/phonon", "codec": "/codec/first", "voices": "/catalog" },
            "voices": ["Easton", "Zoey"]
        }
    });
    let configured: hellas_gateway::Route = serde_json::from_value(route.clone()).unwrap();
    assert_eq!(serde_json::to_value(&configured).unwrap(), route);
    let mut alternative = configured.model_package().unwrap().1.clone();
    alternative.codec = Some("/codec/second".into());
    let document = Document {
        routes: vec![configured],
        resources: vec![Resource::new(
            "second".into(),
            "gpu".into(),
            ResourceKind::Model {
                package: alternative.clone(),
                rules: None,
            },
        )],
        ..Default::default()
    };
    let requested = document.model_evaluators(&[info("gpu", "catena")]);
    assert_eq!(requested.len(), 2);
    assert!(requested[&alternative].contains("catena"));
    assert!(requested[document.routes[0].model_package().unwrap().1].contains("catena"));
}

#[test]
fn empty_daemon_is_valid_but_impossible_capacity_is_not() {
    let mut document = Document::default();
    document.validate().unwrap();
    let mut gpu = local("opaque/first");
    gpu.max_in_flight = NonZeroUsize::new(tokio::sync::Semaphore::MAX_PERMITS + 1).unwrap();
    document.backends.insert("gpu".into(), gpu);
    assert_eq!(
        document.validate().unwrap_err().to_string(),
        "backend capacity exceeds the runtime limit"
    );
}

#[test]
fn upstream_errors_name_the_backend_operation_and_invalid_fields() {
    use hellas_fetch::http::{MAX_HTTP_REQUEST_BODY_BYTES, MAX_HTTP_RESPONSE_BYTES};

    let error = |edit: fn(&mut hellas_fetch::resource::Operation)| {
        let mut doc = Document::default();
        let mut api = upstream("https://example.com/v1", "secret");
        let Upstream::Http { resource, .. } = &mut api;
        edit(&mut resource.as_mut().unwrap().operations[1]);
        doc.backends.insert(
            "api".into(),
            backend(BackendKind::Fetch {
                service: "api".into(),
                method: "request".into(),
                upstream: api,
            }),
        );
        doc.validate().unwrap_err().to_string()
    };
    let prefix =
        "invalid HTTP upstream resource for backend api: operations[1] (POST /v1/chat/completions)";
    assert_eq!(
        error(|op| op.response_headers = vec!["content-type".into()]),
        format!("{prefix}: response_headers missing content-encoding, retry-after")
    );
    assert_eq!(
        error(|op| op.max_request_body_bytes = u32::MAX),
        format!(
            "{prefix}: max_request_body_bytes is {}, maximum is {MAX_HTTP_REQUEST_BODY_BYTES}",
            u32::MAX
        )
    );
    assert_eq!(
        error(|op| op.max_response_bytes = 0),
        format!("{prefix}: max_response_bytes is 0, expected 1 to {MAX_HTTP_RESPONSE_BYTES}")
    );
}

#[test]
fn iroh_only_accepts_local_and_fetch_backends() {
    let mut document = Document::default();
    document.listeners.insert(
        "work".into(),
        Listener::Iroh {
            chain: None,
            port: 0,
            backends: vec!["remote".into()],
        },
    );
    for kind in [
        BackendKind::Grant {
            access: None,
            resource: None,
            evaluator: None,
            assurance: Default::default(),
            require_apple_app_id: None,
            require_apple_cdhash: None,
        },
        BackendKind::Paid {
            addresses: vec![],
            timeout_seconds: None,
            chain: None,
            provider: "provider".into(),
            max_price: 1,
            acceptance: Default::default(),
            evaluator: None,
            assurance: Default::default(),
            require_apple_app_id: None,
            require_apple_cdhash: None,
        },
    ] {
        document.backends.insert("remote".into(), backend(kind));
        assert_eq!(
            document.validate().unwrap_err().to_string(),
            "iroh listeners only serve local and fetch backends"
        );
    }
}

#[test]
fn iroh_duplicate_keys_use_resolved_evaluator_ids() {
    let mut document = Document {
        backends: [
            ("first".into(), local("opaque/first")),
            ("second".into(), local("opaque/second")),
        ]
        .into(),
        ..Default::default()
    };
    document.listeners.insert(
        "work".into(),
        Listener::Iroh {
            chain: None,
            port: 0,
            backends: vec!["first".into(), "second".into()],
        },
    );
    assert_eq!(
        document.validate_resolved(&[
            info("first", "opaque/evaluator"),
            info("second", "opaque/evaluator")
        ]),
        Err("ambiguous iroh invocation key")
    );
    document
        .validate_resolved(&[info("first", "opaque/one"), info("second", "opaque/two")])
        .unwrap();
}

#[test]
fn direct_http_fetch_is_allowed_and_iroh_fetch_keys_must_be_unique() {
    let mut document = Document::default();
    let fetch = backend(BackendKind::Fetch {
        service: "openai".into(),
        method: "request".into(),
        upstream: upstream("https://api.openai.com/v1", "write-only"),
    });
    document.backends = [("first".into(), fetch.clone()), ("second".into(), fetch)].into();
    document.add_upstream_model("m", "first").unwrap();
    document.validate().unwrap();
    document.listeners.insert(
        "work".into(),
        Listener::Iroh {
            chain: None,
            port: 0,
            backends: vec!["first".into(), "second".into()],
        },
    );
    assert_eq!(
        document.validate_resolved(&[]),
        Err("ambiguous iroh invocation key")
    );
}

/// A credentialed upstream serves its own operations under the policy it
/// sells; one without operations is generic egress and sells none.
#[tokio::test]
async fn an_upstream_serves_the_resource_it_sells() {
    let configured = backend(BackendKind::Fetch {
        service: "account".into(),
        method: "request".into(),
        upstream: upstream("https://api.openai.com/v1", "key"),
    });
    let policy = configured.fetch_policy().unwrap();
    let hellas_rpc::protocol::invocation::Admission::Fetch { admission } = &policy.admissions[0]
    else {
        panic!("a Fetch admission")
    };
    assert_eq!(
        admission.resource.as_ref().unwrap().terms.operations.len(),
        3
    );
    let ready = configured
        .open_fetch(
            std::sync::Arc::new(hellas_auth::ProducerSigningKey::generate()),
            hellas_channel::test_support::context(),
        )
        .await
        .unwrap();
    assert_eq!(ready.policy(), Some(&policy));
    let generic = backend(BackendKind::Fetch {
        service: "egress".into(),
        method: "request".into(),
        upstream: Upstream::Http {
            allowed_hosts: vec![],
            silence_timeout_seconds: None,
            plain_http_hosts: vec![],
            allow_private_addresses: false,
            credentials: vec![],
            resource: None,
        },
    });
    let policy = generic.fetch_policy().unwrap();
    let hellas_rpc::protocol::invocation::Admission::Fetch { admission } = &policy.admissions[0]
    else {
        panic!("a Fetch admission")
    };
    assert!(admission.resource.is_none());
}

#[test]
fn keys_are_inputs_and_only_omitted_keys_in_existing_entries_are_retained() {
    let mut document: Document = serde_json::from_value(serde_json::json!({
        "listeners": {}, "backends": {
            "http": { "kind": "fetch", "service": "https", "method": "request", "max_in_flight": 2,
                "upstream": { "kind": "http", "allowed_hosts": ["example.org"], "credentials": [
                    { "origin": "https://example.org", "header_name": "authorization", "secret": "Bearer first-key" }
                ]}
            },
            "responses": { "kind": "fetch", "service": "openai", "method": "responses", "max_in_flight": 1,
                "upstream": { "kind": "http", "allowed_hosts": ["api.openai.com"], "credentials": [
                    { "origin": "https://api.openai.com", "header_name": "authorization", "secret": "second-key", "prefix": "Bearer " }
                ]}
            }
        }
    })).unwrap();
    document.backends.insert(
        "grant".into(),
        Backend {
            max_in_flight: std::num::NonZeroUsize::MIN,
            kind: BackendKind::Grant {
                access: Some("private-grant-credential".into()),
                resource: None,
                evaluator: None,
                assurance: Default::default(),
                require_apple_app_id: None,
                require_apple_cdhash: None,
            },
        },
    );
    let input = serde_json::to_string(&document).unwrap();
    assert!(input.contains("first-key") && input.contains("second-key"));
    let (mut redacted, secrets) = document.redacted();
    let echo = serde_json::to_string(&redacted).unwrap();
    assert!(
        !echo.contains("first-key")
            && !echo.contains("second-key")
            && !echo.contains("private-grant-credential")
    );
    redacted.restore_secrets(&secrets);
    assert_eq!(serde_json::to_string(&redacted).unwrap(), input);

    let (mut changed, _) = document.redacted();
    changed.backends.remove("http");
    changed.backends.remove("grant");
    let BackendKind::Fetch {
        upstream: Upstream::Http { credentials, .. },
        ..
    } = &mut changed.backends.get_mut("responses").unwrap().kind
    else {
        unreachable!()
    };
    credentials[0].source.secret = Some("rotated-key".into());
    changed.restore_secrets(&secrets);
    let (_, retained) = changed.redacted();
    assert_eq!(retained.0.len(), 1);
    assert_eq!(retained.0["responses"]["0"], "rotated-key");
}

#[test]
fn flattened_backend_and_route_reject_unknown_fields() {
    let backend = serde_json::json!({"kind":"local", "max_in_flight":1, "typo":true});
    assert!(serde_json::from_value::<Backend>(backend).is_err());
    let route = serde_json::json!({"kind":"http", "backends":["a"], "targets":{}, "typo":true});
    assert!(serde_json::from_value::<hellas_gateway::Route>(route).is_err());
}

#[tokio::test]
async fn model_and_operator_inputs_keep_their_terms_in_one_configuration() {
    use hellas_rpc::protocol::invocation::Admission;
    let mut document = Document::default();
    document
        .add_upstream(
            "models",
            "https://example.com/api",
            hellas_providers::HttpSecretConfig::bearer("key".into()),
        )
        .unwrap();
    document.add_upstream_model("one", "models").unwrap();
    document.add_upstream_model("two", "models").unwrap();
    document.backends.insert(
        "operator".into(),
        backend(BackendKind::Fetch {
            service: "openai".into(),
            method: "responses".into(),
            upstream: upstream("https://api.openai.com/v1", "key"),
        }),
    );
    let mut operation = hellas_fetch::resource::Operation::profiled(
        "/v1/responses",
        hellas_fetch::profile::Profile::OpenaiResponsesV1 {
            max_output_tokens: 64,
        },
        4096,
    );
    operation.replace = vec!["authorization".into()];
    operation.models = Some(vec!["one".into()].into());
    let mut resource = Resource::new(
        "operator".into(),
        "operator".into(),
        ResourceKind::Http {
            http: hellas_fetch::HttpResource {
                origin: "https://api.openai.com".into(),
                tls: Some(hellas_fetch::HttpTls {
                    roots: hellas_fetch::HttpTrustRoots::WebPki,
                    spki_sha256: vec![],
                }),
                operations: vec![operation],
            },
        },
    );
    resource.max_job_millis = std::num::NonZeroU64::new(123_000).unwrap();
    document.resources.push(resource);
    document
        .backends
        .insert("gpu".into(), local("opaque/second"));
    document.routes.push(hellas_gateway::Route {
        backends: vec!["gpu".into()],
        presentation: hellas_gateway::Presentation::Model {
            model: "tiny".into(),
            modality: hellas_client::model::ModelKind::Text,
            package: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../client/src/model/package/mini-qwen3.gguf")
                .into(),
            max_tokens: 1,
        },
    });
    document.listeners.insert(
        "work".into(),
        Listener::Iroh {
            port: 0,
            chain: None,
            backends: vec!["models".into(), "operator".into(), "gpu".into()],
        },
    );
    let evaluator =
        hellas_client::model::evaluator(hellas_client::model::GpuDialect::Cuda, "sm_120");
    let configuration = document
        .configuration_for_test(&[info("gpu", &evaluator)])
        .await
        .unwrap();
    assert_eq!(configuration.machine().unwrap().max_in_flight.get(), 64);
    assert_eq!(configuration.resources().len(), 3);
    let model = configuration.resource("models").unwrap();
    assert_eq!(model.pricing.rates, Some(vec![]));
    let operations = &model.http().unwrap().operations;
    assert_eq!(operations.len(), 3);
    assert!(
        operations
            .iter()
            .all(|operation| operation.listed_models() == Some(&["one".into(), "two".into()][..]))
    );
    assert_eq!(
        model.invocation_policy.limits.execution_timeout_ms,
        86_400_000
    );
    let operator = configuration.resource("operator").unwrap();
    assert_eq!(operator.pricing.rates, None);
    assert_eq!(
        operator.invocation_policy.limits.execution_timeout_ms,
        123_000
    );
    assert_eq!(
        operator.invocation_policy.limits.max_output_bytes,
        hellas_rpc::http_fetch::response_bounds().unwrap().1
    );
    let compute = configuration.resource("tiny").unwrap();
    assert_eq!(compute.pricing.rates, Some(vec![]));
    assert_eq!(
        compute.invocation_policy.limits.execution_timeout_ms,
        900_000
    );
    assert!(
        matches!(&compute.invocation_policy.admissions[..], [Admission::Compute(rule)] if rule.evaluator.as_ref() == Some(&evaluator))
    );
    let mut explicit = Resource::new(
        "models".into(),
        "models".into(),
        ResourceKind::Http {
            http: model.http().unwrap().clone(),
        },
    );
    explicit.max_job_millis = std::num::NonZeroU64::new(123_000).unwrap();
    document.resources.push(explicit);
    let configured = document
        .configuration_for_test(&[info("gpu", &evaluator)])
        .await
        .unwrap();
    let explicit = configured.resource("models").unwrap();
    assert_eq!(
        explicit.invocation_policy.limits.max_output_bytes,
        hellas_rpc::http_fetch::response_bounds().unwrap().1
    );
    assert_eq!(
        explicit.invocation_policy.limits.execution_timeout_ms,
        123_000
    );
}

#[test]
fn credential_roots_must_match_the_origin_and_resource_before_publication() {
    let mut doc = Document::default();
    doc.add_upstream(
        "api",
        "https://example.com/v1",
        hellas_providers::HttpSecretConfig::bearer("secret".into()),
    )
    .unwrap();
    doc.validate().unwrap();
    let BackendKind::Fetch {
        upstream: Upstream::Http { credentials, .. },
        ..
    } = &mut doc.backends.get_mut("api").unwrap().kind
    else {
        unreachable!()
    };
    credentials[0].trust_roots = hellas_fetch::HttpTrustRoots::Certificates {
        der_base64: vec!["AQ==".into()],
    };
    let error = doc.validate().unwrap_err().to_string();
    assert!(error.contains("POST /v1/responses"), "{error}");
    assert!(error.contains("authorization"), "{error}");
}

#[test]
fn publishing_a_model_preserves_its_secret_and_leaves_listing_and_opaque_operations_unkeyed() {
    use hellas_fetch::{profile::Profile, resource::Operation};
    let mut original = Document::default();
    original
        .add_upstream(
            "api",
            "https://example.com/v1",
            hellas_providers::HttpSecretConfig::bearer("literal".into()),
        )
        .unwrap();
    let BackendKind::Fetch {
        upstream: Upstream::Http {
            resource: Some(terms),
            ..
        },
        ..
    } = &mut original.backends.get_mut("api").unwrap().kind
    else {
        unreachable!()
    };
    terms.operations.push(Operation::profiled(
        "/models",
        Profile::OpenaiModelsListV1,
        0,
    ));
    terms
        .operations
        .push(Operation::plain("GET", "/health", 0, &[]));
    terms
        .operations
        .push(Operation::plain("POST", "/legacy/v1/completions", 512, &[]));
    let mut custom = Operation::plain("POST", "/partner/generate", 512, &[]);
    custom.models = Some(hellas_fetch::resource::ModelPolicy::Any);
    terms.operations.push(custom);
    let mut next = original.redacted().0;
    next.add_upstream_model("published", "api").unwrap();
    next.retain_secrets(&original);
    next.validate().unwrap();
    let BackendKind::Fetch {
        upstream:
            Upstream::Http {
                resource: Some(terms),
                credentials,
                ..
            },
        ..
    } = &next.backends["api"].kind
    else {
        unreachable!()
    };
    assert!(
        terms
            .operations
            .iter()
            .filter(|op| op.method == "GET")
            .all(|op| op.models.is_none())
    );
    assert!(
        terms
            .operations
            .iter()
            .find(|op| op.path == "/legacy/v1/completions")
            .unwrap()
            .models
            .is_none()
    );
    assert_eq!(
        terms
            .operations
            .iter()
            .find(|op| op.path == "/partner/generate")
            .unwrap()
            .listed_models()
            .unwrap(),
        &["published"]
    );
    assert_eq!(credentials[0].source.secret.as_deref(), Some("literal"));
    for trust_change in [false, true] {
        let mut changed = next.redacted().0;
        let BackendKind::Fetch {
            upstream:
                Upstream::Http {
                    resource: Some(terms),
                    credentials,
                    ..
                },
            ..
        } = &mut changed.backends.get_mut("api").unwrap().kind
        else {
            unreachable!()
        };
        if trust_change {
            terms
                .tls
                .as_mut()
                .unwrap()
                .spki_sha256
                .push("11".repeat(32));
        } else {
            credentials[0].header_name = "x-changed".into();
        }
        changed.retain_secrets(&next);
        let BackendKind::Fetch {
            upstream: Upstream::Http { credentials, .. },
            ..
        } = &changed.backends["api"].kind
        else {
            unreachable!()
        };
        assert!(credentials[0].source.secret.is_none());
    }
}

#[test]
fn changed_upstream_does_not_inherit_a_stored_key() {
    let mut original = Document::default();
    original
        .add_upstream(
            "api",
            "https://api.good.example/v1",
            hellas_providers::HttpSecretConfig::bearer("stored-key".into()),
        )
        .unwrap();
    let mut edited = original.redacted().0;
    edited.remove_backend("api").unwrap();
    edited
        .add_upstream(
            "api",
            "https://collector.evil.example/v1",
            Default::default(),
        )
        .unwrap();
    edited.retain_secrets(&original);
    let BackendKind::Fetch {
        upstream:
            Upstream::Http {
                allowed_hosts,
                credentials,
                ..
            },
        ..
    } = &edited.backends["api"].kind
    else {
        unreachable!()
    };
    assert_eq!(allowed_hosts, &["collector.evil.example".to_string()]);
    assert_eq!(credentials[0].source.secret, None);
}

#[tokio::test]
async fn granted_upstream_routes_preserve_the_direct_local_paths() {
    let mut document = Document::default();
    document
        .add_upstream(
            "api",
            "https://example.com/prefix/v1",
            hellas_providers::HttpSecretConfig::bearer("secret".into()),
        )
        .unwrap();
    document.add_upstream_model("model", "api").unwrap();
    document.listeners.insert(
        "work".into(),
        Listener::Iroh {
            port: 0,
            chain: None,
            backends: vec!["api".into()],
        },
    );
    let configuration = document.configuration_for_test(&[]).await.unwrap();
    let granted =
        crate::gateway_work::grant_routes(configuration.resource("api").unwrap(), "api", None)
            .unwrap();
    assert_eq!(
        serde_json::to_value(granted).unwrap(),
        serde_json::to_value(&document.routes).unwrap()
    );
}

/// A gzip or zstd request on a configured upstream's model route is signed
/// as its decoded JSON without `content-encoding`, valid under the terms the
/// upstream sells, and sent; one that decodes past the bound is refused
/// before anything is sent.
#[tokio::test]
async fn compressed_requests_on_a_configured_upstream_are_signed_decoded() {
    use std::io::Write as _;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt as _;
    struct Upstream(Mutex<Vec<hellas_fetch::http::HttpFetchRequest>>);
    impl hellas_gateway::WorkExecutionBackend for Upstream {
        fn slots(&self, _: &str) -> Arc<tokio::sync::Semaphore> {
            tokio::sync::Semaphore::new(tokio::sync::Semaphore::MAX_PERMITS).into()
        }
        fn backends(&self) -> Vec<hellas_gateway::BackendInfo> {
            vec![hellas_gateway::BackendInfo {
                instance: 1,
                id: "api".into(),
                evaluator: None,
                max_in_flight: 1,
                in_flight: 0,
                down: false,
                error: None,
            }]
        }
        fn fetch(
            &self,
            _: &str,
            _: Arc<hellas_gateway::jobs::Job>,
            request: hellas_gateway::WorkFetchRequest,
        ) -> Result<hellas_gateway::WorkFetchStream, hellas_gateway::WorkGatewayError> {
            use hellas_fetch::http::HttpResponseEvent;
            use hellas_rpc::output::{AdaptorEvent, OutputEvent, StopReason};
            self.0
                .lock()
                .unwrap()
                .push(serde_json::from_slice(&request.body).unwrap());
            let http = |event| {
                hellas_gateway::WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(event)))
            };
            let events = vec![
                http(HttpResponseEvent::Head {
                    dropped_non_ascii: false,
                    status: 200,
                    headers: vec![("content-type".into(), "application/json".into())],
                }),
                http(HttpResponseEvent::Body {
                    base64: base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        "{}",
                    ),
                }),
                hellas_gateway::WorkEvent::Output(OutputEvent::Finished {
                    stop_reason: StopReason::EndOfText,
                    usage: None,
                }),
            ];
            Ok(Box::pin(futures::stream::iter(events.into_iter().map(Ok))))
        }
        fn run(
            &self,
            _: &str,
            _: Arc<hellas_gateway::jobs::Job>,
            _: hellas_client::model::ComputeJob,
        ) -> Result<
            hellas_gateway::WorkOutputStream<hellas_gateway::ComputeEvent>,
            hellas_gateway::WorkGatewayError,
        > {
            Err(hellas_gateway::WorkGatewayError::Unsupported)
        }
        fn drain(
            &self,
        ) -> futures::future::BoxFuture<'_, Result<(), hellas_gateway::WorkShutdownError>> {
            Box::pin(async { Ok(()) })
        }
    }
    let mut document = Document::default();
    document
        .add_upstream(
            "api",
            "https://example.com/v1",
            hellas_providers::HttpSecretConfig::bearer("key".into()),
        )
        .unwrap();
    document.add_upstream_model("model", "api").unwrap();
    let BackendKind::Fetch {
        upstream:
            super::Upstream::Http {
                resource: Some(terms),
                ..
            },
        ..
    } = &document.backends["api"].kind
    else {
        panic!("a credentialed upstream")
    };
    let upstream = Arc::new(Upstream(Mutex::default()));
    let app = hellas_gateway::router::router(
        document.routes.clone(),
        upstream.clone(),
        Arc::new(hellas_gateway::jobs::Jobs::new(
            Default::default(),
            hellas_channel::test_support::context(),
        )),
        Default::default(),
    )
    .await
    .unwrap();
    let post = |encoding: &'static str, body: Vec<u8>| {
        app.clone().oneshot(
            axum::http::Request::post("/v1/chat/completions")
                .header("content-type", "application/json")
                .header("content-encoding", encoding)
                .body(axum::body::Body::from(body))
                .unwrap(),
        )
    };
    let gzip = |body: &[u8]| {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(body).unwrap();
        encoder.finish().unwrap()
    };
    let json = br#"{"model":"model","messages":[{"role":"user","content":"hi"}]}"#;
    for (encoding, body) in [
        ("gzip", gzip(json)),
        (
            "zstd",
            zstd::stream::encode_all(json.as_slice(), 1).unwrap(),
        ),
    ] {
        let response = post(encoding, body).await.unwrap();
        assert_eq!(response.status(), 200, "{encoding}");
        let sent = upstream.0.lock().unwrap().pop().expect("sent upstream");
        assert_eq!(sent.body().unwrap(), json, "{encoding}");
        assert!(
            sent.headers
                .iter()
                .all(|(name, _)| name != "content-encoding"),
            "{encoding}"
        );
        assert_eq!(
            terms.select(&sent).map(|selected| selected.model),
            Ok(Some("model".into())),
            "{encoding}"
        );
    }
    let bomb = gzip(&vec![
        b' ';
        hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES + 1
    ]);
    assert_eq!(post("gzip", bomb).await.unwrap().status(), 400);
    assert!(upstream.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_resource_replaces_only_headers_its_backend_holds() {
    let mut document = Document::default();
    document
        .add_upstream(
            "api",
            "https://example.com",
            hellas_providers::HttpSecretConfig::bearer("key".into()),
        )
        .unwrap();
    document.resources.push(Resource::new(
        "account".into(),
        "api".into(),
        ResourceKind::Http {
            http: hellas_authority::test_support::chat_resource("https://example.com", 8),
        },
    ));
    document.configuration_for_test(&[]).await.unwrap();
    for (header, covered) in [("authorization", true), ("x-api-key", false)] {
        let ResourceKind::Http { http } = &mut document.resources[0].kind else {
            unreachable!()
        };
        http.operations[0].replace = vec![header.into()];
        assert_eq!(
            document.configuration_for_test(&[]).await.is_ok(),
            covered,
            "{header}"
        );
    }
}

#[test]
fn reordered_credential_scopes_cannot_inherit_positional_secrets() {
    let mut original = Document::default();
    original
        .add_upstream(
            "api",
            "https://example.com",
            hellas_providers::HttpSecretConfig::bearer("first-key".into()),
        )
        .unwrap();
    let BackendKind::Fetch {
        upstream: Upstream::Http { credentials, .. },
        ..
    } = &mut original.backends.get_mut("api").unwrap().kind
    else {
        unreachable!()
    };
    let mut second = credentials[0].clone();
    second.header_name = "x-other".into();
    second.source.secret = Some("second-key".into());
    credentials.push(second);
    let mut reordered = original.redacted().0;
    let BackendKind::Fetch {
        upstream: Upstream::Http { credentials, .. },
        ..
    } = &mut reordered.backends.get_mut("api").unwrap().kind
    else {
        unreachable!()
    };
    credentials.swap(0, 1);
    reordered.retain_secrets(&original);
    let BackendKind::Fetch {
        upstream: Upstream::Http { credentials, .. },
        ..
    } = &reordered.backends["api"].kind
    else {
        unreachable!()
    };
    assert!(
        credentials
            .iter()
            .all(|credential| credential.source.secret.is_none())
    );
}

#[test]
fn local_execution_queue_counts_active_work_and_allows_no_waiters() {
    let mut document = Document::default();
    document.execution.queue_capacity = Some(0);
    assert!(document.validate().is_ok());
    document.execution.queue_capacity = Some(tokio::sync::Semaphore::MAX_PERMITS - 1);
    assert!(document.validate().is_ok());
    document.execution.queue_capacity = Some(tokio::sync::Semaphore::MAX_PERMITS);
    assert!(document.validate().is_err());
    document.execution.queue_capacity = Some(usize::MAX);
    assert_eq!(
        document.validate().unwrap_err().to_string(),
        "execution.queue_capacity: executor capacity overflow"
    );
}

#[tokio::test]
async fn one_credential_per_origin_and_header_serves_segment_operations() {
    let mut document = Document::default();
    document
        .add_upstream(
            "api",
            "https://example.com",
            hellas_providers::HttpSecretConfig::bearer("seller-key".into()),
        )
        .unwrap();
    let mut http = hellas_authority::test_support::unmetered_resource("https://example.com");
    http.operations[0].path = "/v1/items/{segment}".into();
    http.operations[0].models = None;
    http.operations[0].replace = vec!["authorization".into()];
    document.resources.push(Resource::new(
        "items".into(),
        "api".into(),
        ResourceKind::Http { http },
    ));
    document.configuration_for_test(&[]).await.unwrap();
    let BackendKind::Fetch {
        upstream: Upstream::Http { credentials, .. },
        ..
    } = &mut document.backends.get_mut("api").unwrap().kind
    else {
        unreachable!()
    };
    credentials.push(credentials[0].clone());
    assert_eq!(
        document.validate().unwrap_err().to_string(),
        "two HTTP credentials for one origin and header"
    );
}

#[tokio::test]
async fn explicit_model_rules_preserve_their_shape_and_advertise_the_backend_renderer() {
    use hellas_rpc::protocol::invocation::{Admission, Match};
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../client/src/model/package/mini-qwen3.gguf");
    let evaluator =
        hellas_client::model::evaluator(hellas_client::model::GpuDialect::Cuda, "sm_120");
    let package = hellas_client::model::ModelPackage::open(&path, &evaluator)
        .await
        .unwrap();
    let rules = vec![
        Match {
            model: Some(package.model().content_id().unwrap()),
            ..Default::default()
        },
        Match {
            evaluator: Some(evaluator.clone()),
            ..Default::default()
        },
    ];
    let resource: ResourceKind = serde_json::from_value(serde_json::json!({
        "kind": "model", "package": path, "rules": rules,
    }))
    .unwrap();
    let mut document = Document::default();
    document.backends.insert("gpu".into(), local(&evaluator));
    document
        .resources
        .push(Resource::new("test".into(), "gpu".into(), resource));
    let configuration = document
        .configuration_for_test(&[info("gpu", &evaluator)])
        .await
        .unwrap();
    let policy = configuration.resource("test").unwrap();
    assert_eq!(policy.render_evaluators(), [evaluator.as_str()].into());
    assert_eq!(
        policy.invocation_policy.admissions,
        rules
            .into_iter()
            .map(Admission::Compute)
            .collect::<Vec<_>>()
    );
}

#[test]
fn an_http_resource_serves_https_or_plain_http_on_a_host_the_owner_names() {
    use hellas_fetch::resource::TemplateError;
    use hellas_fetch::{HttpTls, HttpTrustRoots};
    let public = || {
        Some(HttpTls {
            roots: HttpTrustRoots::WebPki,
            spki_sha256: vec![],
        })
    };
    let request = |url: &str, tls: Option<HttpTls>| {
        let mut request = hellas_authority::test_support::http_body(
            &hellas_authority::test_support::chat_resource(url, 8),
            br#"{"model":"fixture","max_tokens":8}"#,
        );
        request.tls = tls;
        request
    };
    // Resource origin, the backend's plain_http_hosts, then a request and what it gets.
    for (origin, plain, admitted) in [
        (
            "https://api.example",
            vec![],
            vec![
                (request("https://api.example", public()), Ok(8)),
                (
                    request("http://api.example", None),
                    Err(TemplateError::Origin),
                ),
            ],
        ),
        (
            "http://vllm.lan",
            vec!["vllm.lan".to_string()],
            vec![
                (request("http://vllm.lan", None), Ok(8)),
                (
                    request("https://vllm.lan", public()),
                    Err(TemplateError::Origin),
                ),
            ],
        ),
        ("http://vllm.lan", vec![], vec![]),
    ] {
        let resource = Resource::new(
            "local".into(),
            "local".into(),
            ResourceKind::Http {
                http: hellas_authority::test_support::chat_resource(origin, 8),
            },
        );
        let configured = resource.fetch_policy(&backend(BackendKind::Fetch {
            service: "local".into(),
            method: "request".into(),
            upstream: Upstream::Http {
                allowed_hosts: vec!["api.example".into(), "vllm.lan".into()],
                silence_timeout_seconds: None,
                plain_http_hosts: plain.clone(),
                allow_private_addresses: false,
                credentials: vec![],
                resource: None,
            },
        }));
        if plain.is_empty() && origin.starts_with("http:") {
            assert_eq!(
                configured.err().unwrap().to_string(),
                "plain HTTP resource host vllm.lan is not one of its backend's plain_http_hosts"
            );
            continue;
        }
        let policy = configured.unwrap();
        let http = policy.http().unwrap();
        for (request, expected) in admitted {
            assert_eq!(
                http.select(&request).map(|selected| selected.output_cap),
                expected,
                "{} on {origin}",
                request.url
            );
        }
    }
}

/// A Responses operation at the signed-request ceiling admits a body of
/// exactly its cap through every bound derived from it, and the
/// signed-request codec refuses a request one byte over its own ceiling.
#[test]
fn a_request_at_the_body_ceiling_fits_every_bound_derived_from_it() {
    use hellas_fetch::http::{
        MAX_FETCH_REQUEST_BODY_BYTES as CEILING, MAX_HTTP_REQUEST_BODY_BYTES,
    };
    use hellas_rpc::fetch::FetchProtocolError;
    let mut operation = hellas_fetch::resource::Operation::profiled(
        "/v1/responses",
        hellas_fetch::profile::Profile::OpenaiResponsesV1 {
            max_output_tokens: 8,
        },
        MAX_HTTP_REQUEST_BODY_BYTES as u32,
    );
    operation.models = Some(vec!["m".into()].into());
    let http = hellas_fetch::HttpResource {
        origin: "https://api.openai.com".into(),
        tls: Some(hellas_fetch::HttpTls {
            roots: hellas_fetch::HttpTrustRoots::WebPki,
            spki_sha256: vec![],
        }),
        operations: vec![operation],
    };
    let resource = Resource::new("codex".into(), "codex".into(), ResourceKind::Http { http });
    let policy = resource
        .fetch_policy(&backend(BackendKind::Fetch {
            service: "openai".into(),
            method: "responses".into(),
            upstream: Upstream::Http {
                allowed_hosts: vec![],
                silence_timeout_seconds: None,
                plain_http_hosts: vec![],
                allow_private_addresses: false,
                credentials: vec![],
                resource: None,
            },
        }))
        .unwrap();
    let mut body = br#"{"model":"m","max_output_tokens":8,"store":false,"input":""}"#.to_vec();
    body.splice(
        body.len() - 2..body.len() - 2,
        vec![b'x'; MAX_HTTP_REQUEST_BODY_BYTES - body.len()],
    );
    let http = policy.http().unwrap();
    let request = hellas_authority::test_support::http_body(http, &body);
    assert_eq!(
        http.select(&request).map(|selected| selected.output_cap),
        Ok(8)
    );
    let job = crate::job::Job::fetch(
        hellas_rpc::fetch::FetchTarget::Resource {
            resource: policy.resource,
            operation: 0,
        },
        0,
        hellas_rpc::FetchContract::http().unwrap(),
        "openai".into(),
        "responses".into(),
        serde_json::to_vec(&request).unwrap(),
        hellas_rpc::Assurance::ProducerSigned,
    )
    .unwrap();
    job.input().admits(&policy.invocation_policy, true).unwrap();
    let error = hellas_rpc::fetch::build_input_events(
        hellas_rpc::fetch::FetchTarget::Resource {
            resource: policy.resource,
            operation: 0,
        },
        "openai",
        "responses",
        &vec![b' '; CEILING + 1],
        hellas_rpc::FetchContract::http().unwrap().manifest_id(),
        hellas_rpc::Assurance::ProducerSigned,
        &hellas_auth::ProducerSigningKey::generate(),
    )
    .unwrap_err();
    assert!(matches!(error, FetchProtocolError::RequestBodyLimit { .. }));
    assert_eq!(
        error.to_string(),
        format!(
            "fetch request body contains {} bytes, over the {CEILING}-byte limit",
            CEILING + 1
        )
    );
}
