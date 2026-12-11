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
        document.validate(),
        Err("backend capacity exceeds the runtime limit")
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
            document.validate(),
            Err("iroh listeners only serve local and fetch backends")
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
        method: "responses".into(),
        upstream: Upstream::OpenaiResponses {
            secret: Some("write-only".into()),
        },
    });
    document.backends = [("first".into(), fetch.clone()), ("second".into(), fetch)].into();
    document.routes.push(hellas_gateway::Route {
        backends: vec!["first".into()],
        presentation: hellas_gateway::Presentation::Responses {
            service: "openai".into(),
            method: "responses".into(),
            models: vec![],
            overrides: Default::default(),
        },
    });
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

#[tokio::test]
async fn external_upstream_binds_the_configured_route_and_contract() {
    use hellas_adaptors::openai::responses::fetch::{
        OpenAiResponsesAdaptorFactory, responses_contract,
    };
    use std::sync::Arc;

    let external = |contract| {
        backend(BackendKind::Fetch {
            service: "account".into(),
            method: "responses".into(),
            upstream: Upstream::ExternalResponses { contract },
        })
    };
    let open = |route: &crate::FetchRoute, _: &hellas_rpc::FetchContract| {
        assert_eq!(route, &crate::FetchRoute::new("account", "responses"));
        Ok(crate::FetchRouteEntry::new(
            Arc::new(hellas_executor::MockFetchProvider::new(
                responses_contract()?.manifest_id(),
            )),
            Arc::new(OpenAiResponsesAdaptorFactory::new()?),
            Default::default(),
        )?)
    };
    let signer = Arc::new(hellas_auth::ProducerSigningKey::generate());
    let configured = external(responses_contract().unwrap());
    let ready = configured
        .open_fetch(
            signer.clone(),
            hellas_channel::test_support::context(),
            Some(&open),
        )
        .await
        .unwrap();
    assert_eq!(ready.policy(), Some(&configured.fetch_policy().unwrap()));

    let other = external(hellas_channel::test_support::test_responses_contract());
    let Err(error) = other
        .open_fetch(signer, hellas_channel::test_support::context(), Some(&open))
        .await
    else {
        panic!("accepted an adaptor for a different contract")
    };
    assert_eq!(
        error.to_string(),
        "external upstream does not implement the configured contract"
    );
    assert!(
        external(hellas_rpc::FetchContract::http().unwrap())
            .fetch_policy()
            .is_err()
    );
}

#[test]
fn keys_are_inputs_and_only_omitted_keys_in_existing_entries_are_retained() {
    let mut document: Document = serde_json::from_value(serde_json::json!({
        "listeners": {}, "backends": {
            "http": { "kind": "fetch", "service": "https", "method": "request", "max_in_flight": 2,
                "upstream": { "kind": "http", "allowed_hosts": ["example.org"], "credentials": [
                    { "allowed_origins": ["https://example.org"], "allowed_paths": ["/api"], "allowed_methods": ["POST"], "header_name": "authorization", "secret": "Bearer first-key" }
                ]}
            },
            "responses": { "kind": "fetch", "service": "openai", "method": "responses", "max_in_flight": 1,
                "upstream": { "kind": "openai_responses", "secret": "second-key" }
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
        upstream: Upstream::OpenaiResponses { secret },
        ..
    } = &mut changed.backends.get_mut("responses").unwrap().kind
    else {
        unreachable!()
    };
    *secret = Some("rotated-key".into());
    changed.restore_secrets(&secrets);
    let (_, retained) = changed.redacted();
    assert_eq!(retained.0.len(), 1);
    assert_eq!(retained.0["responses"]["bearer"], "rotated-key");
}

#[test]
fn flattened_backend_and_route_reject_unknown_fields() {
    let backend = serde_json::json!({"kind":"local", "max_in_flight":1, "typo":true});
    assert!(serde_json::from_value::<Backend>(backend).is_err());
    let route = serde_json::json!({"kind":"responses", "backends":["a"], "service":"openai", "method":"responses", "typo":true});
    assert!(serde_json::from_value::<hellas_gateway::Route>(route).is_err());
}

#[tokio::test]
async fn model_and_operator_inputs_keep_their_terms_in_one_configuration() {
    use hellas_rpc::protocol::invocation::Admission;
    use hellas_rpc::protocol::invocation::responses::ResponsesResource;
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
            upstream: Upstream::OpenaiResponses {
                secret: Some("key".into()),
            },
        }),
    );
    let mut resource = Resource::new(
        "operator".into(),
        "operator".into(),
        ResourceKind::Responses {
            limits: Default::default(),
            responses: ResponsesResource {
                model: "one".into(),
                max_output_tokens: 64,
                settings:
                    hellas_rpc::protocol::invocation::responses::ResponsesSettings::Unrestricted(
                        Default::default(),
                    ),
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
    let paths = model.http.as_ref().unwrap().model_policy.as_ref().unwrap();
    assert_eq!(paths.len(), 3);
    assert!(paths.iter().all(|path| path.models == ["one", "two"]));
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
        hellas_rpc::protocol::invocation::responses::ResponsesOutput::for_events(
            ResponsesLimits::default().max_output_events.get(),
        )
        .unwrap()
        .max_output_bytes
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
            http: model.http.clone().unwrap(),
        },
    );
    explicit.max_job_millis = std::num::NonZeroU64::new(123_000).unwrap();
    document.resources.push(explicit);
    let configured = document
        .configuration_for_test(&[info("gpu", &evaluator)])
        .await
        .unwrap();
    let explicit = configured.resource("models").unwrap();
    assert_eq!(explicit.invocation_policy.limits.max_output_bytes, 4 << 20);
    assert_eq!(
        explicit.invocation_policy.limits.execution_timeout_ms,
        123_000
    );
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

#[test]
fn model_api_templates_require_versioned_paths_before_adding_routes() {
    let mut document = Document::default();
    document
        .add_upstream(
            "api",
            "https://example.com",
            hellas_providers::HttpSecretConfig::bearer("key".into()),
        )
        .unwrap();
    let BackendKind::Fetch {
        upstream: Upstream::Http { credentials, .. },
        ..
    } = &mut document.backends.get_mut("api").unwrap().kind
    else {
        unreachable!()
    };
    credentials.first_mut().unwrap().allowed_paths = vec!["/v1/responses".into(), "/health".into()];
    assert!(document.add_upstream_model("model", "api").is_err());
    assert!(document.routes.is_empty());
}

#[tokio::test]
async fn scope_account_consent_mismatch_is_rejected() {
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
    assert!(document.configuration_for_test(&[]).await.is_err());
    let ResourceKind::Http { http } = &mut document.resources[0].kind else {
        unreachable!()
    };
    http.account_backed = true;
    http.paths.push("/health".into());
    document.configuration_for_test(&[]).await.unwrap();
    let ResourceKind::Http { http } = &mut document.resources[0].kind else {
        unreachable!()
    };
    http.paths = vec!["/health".into()];
    assert!(document.configuration_for_test(&[]).await.is_err());
    let ResourceKind::Http { http } = &mut document.resources[0].kind else {
        unreachable!()
    };
    http.account_backed = false;
    document.configuration_for_test(&[]).await.unwrap();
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
    second.allowed_paths = vec!["/other".into()];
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
    assert!(document.validate().is_err());
}

#[tokio::test]
async fn segment_templates_are_validated_and_require_account_backing_for_covered_resources() {
    let mut document = Document::default();
    document
        .add_upstream(
            "api",
            "https://example.com",
            hellas_providers::HttpSecretConfig::bearer("seller-key".into()),
        )
        .unwrap();
    let credential = {
        let BackendKind::Fetch {
            upstream: Upstream::Http { credentials, .. },
            ..
        } = &mut document.backends.get_mut("api").unwrap().kind
        else {
            unreachable!()
        };
        credentials[0].allowed_paths = vec!["/v1/items/{segment}".into()];
        credentials[0].clone()
    };
    document.validate().unwrap();
    let mut http = hellas_authority::test_support::chat_resource("https://example.com", 8);
    http.paths = vec!["/v1/items/default".into()];
    http.account_backed = false;
    document.resources.push(Resource::new(
        "items".into(),
        "api".into(),
        ResourceKind::Http { http },
    ));
    assert!(document.configuration_for_test(&[]).await.is_err());
    let ResourceKind::Http { http } = &mut document.resources[0].kind else {
        unreachable!()
    };
    http.account_backed = true;
    document.configuration_for_test(&[]).await.unwrap();
    let BackendKind::Fetch {
        upstream: Upstream::Http { credentials, .. },
        ..
    } = &mut document.backends.get_mut("api").unwrap().kind
    else {
        unreachable!()
    };
    let mut exact = credential;
    exact.allowed_paths = vec!["/v1/items/default".into()];
    credentials.push(exact);
    assert_eq!(
        document.validate().unwrap_err(),
        "overlapping HTTP credential scopes"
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
    use hellas_fetch::http::HttpFetchRequest;
    use hellas_fetch::template::TemplateError;
    use hellas_fetch::{HttpTls, HttpTrustRoots};
    let public = || {
        Some(HttpTls {
            roots: HttpTrustRoots::WebPki,
            spki_sha256: vec![],
        })
    };
    let request = |url: &str, tls: Option<HttpTls>| HttpFetchRequest {
        url: format!("{url}/v1/chat/completions"),
        method: "POST".into(),
        headers: vec![],
        body_base64: "eyJtYXhfdG9rZW5zIjo4fQ==".into(),
        tls,
        max_response_bytes: 4096,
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
                plain_http_hosts: plain.clone(),
                allow_private_addresses: false,
                credentials: vec![],
            },
        }));
        if plain.is_empty() && origin.starts_with("http:") {
            assert_eq!(
                configured.err().unwrap().to_string(),
                "plain HTTP resource host vllm.lan is not one of its backend's plain_http_hosts"
            );
            continue;
        }
        let http = configured.unwrap().http.unwrap();
        for (request, expected) in admitted {
            assert_eq!(
                http.matches(&request),
                expected,
                "{} on {origin}",
                request.url
            );
        }
    }
}

/// A Responses resource configured at the protocol's request ceiling admits a
/// signed body of exactly that size through every bound derived from it, and
/// the signed-request codec refuses one byte more.
#[test]
fn a_request_at_the_body_ceiling_fits_every_bound_derived_from_it() {
    use hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES as CEILING;
    use hellas_rpc::fetch::FetchProtocolError;
    let resource = Resource::new(
        "codex".into(),
        "codex".into(),
        ResourceKind::Responses {
            limits: ResponsesLimits {
                max_request_body_bytes: std::num::NonZeroU32::new(CEILING as u32).unwrap(),
                ..Default::default()
            },
            responses: hellas_rpc::protocol::invocation::responses::ResponsesResource {
                model: "m".into(),
                max_output_tokens: 8,
                settings:
                    hellas_rpc::protocol::invocation::responses::ResponsesSettings::Unrestricted(
                        Default::default(),
                    ),
            },
        },
    );
    let policy = resource
        .fetch_policy(&backend(BackendKind::Fetch {
            service: "openai".into(),
            method: "responses".into(),
            upstream: Upstream::OpenaiResponses { secret: None },
        }))
        .unwrap();
    let body = |size: usize| {
        let mut body = br#"{"model":"m","max_output_tokens":8,"input":""}"#.to_vec();
        body.splice(
            body.len() - 2..body.len() - 2,
            vec![b'x'; size - body.len()],
        );
        body
    };
    let at_ceiling = body(CEILING);
    assert_eq!(
        policy.responses.as_ref().unwrap().matches(&at_ceiling),
        Ok(8)
    );
    let job = crate::job::Job::fetch(
        0,
        hellas_adaptors::openai::responses::fetch::responses_contract().unwrap(),
        "openai".into(),
        "responses".into(),
        at_ceiling,
        hellas_rpc::Assurance::ProducerSigned,
    )
    .unwrap();
    job.input().admits(&policy.invocation_policy, true).unwrap();
    let error = hellas_rpc::fetch::build_input_events(
        "openai",
        "responses",
        &body(CEILING + 1),
        hellas_adaptors::openai::responses::fetch::responses_contract()
            .unwrap()
            .manifest_id(),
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

/// A full-cap answer at the default Responses limits, one token per delta and
/// half of it one large tool call, streams through the projector and the
/// executor within the derived bounds and ends verified with its usage.
#[tokio::test]
async fn a_full_cap_answer_at_the_default_limits_ends_verified() {
    use hellas_adaptors::openai::responses::fetch::{
        OpenAiResponsesAdaptorFactory, responses_contract,
    };
    use hellas_rpc::protocol::invocation::responses::{
        ResponsesResource, ResponsesSettings, force, max_output_cap,
    };
    use serde_json::json;
    use std::sync::Arc;

    let limits = ResponsesLimits::default();
    let cap = max_output_cap(limits.max_output_events.get());
    let backend = backend(BackendKind::Fetch {
        service: "account".into(),
        method: "responses".into(),
        upstream: Upstream::ExternalResponses {
            contract: responses_contract().unwrap(),
        },
    });
    let resource = Resource::new(
        "agents".into(),
        "account".into(),
        ResourceKind::Responses {
            responses: ResponsesResource {
                model: "fixture".into(),
                max_output_tokens: cap,
                settings: ResponsesSettings::Unrestricted(Default::default()),
            },
            limits,
        },
    );
    let policy = resource.fetch_policy(&backend).unwrap().invocation_policy;

    let request = json!({"model": "fixture", "max_output_tokens": cap, "input": "write the patch"});
    let mut upstream = request.as_object().unwrap().clone();
    force(&mut upstream);
    // One token per delta: text first, then one tool call carrying the rest.
    let text_tokens = cap / 2;
    let call_tokens = cap - text_tokens;
    let message = "msg_68f0c2a1b3d4e5f60718293a4b5c6d7e8f9012345";
    let call = "fc_68f0c2a1b3d4e5f60718293a4b5c6d7e8f9012345";
    let mut events = vec![
        json!({"type": "response.output_item.added", "output_index": 0,
        "item": {"type": "message", "id": message, "role": "assistant", "content": []}}),
    ];
    let mut text = String::new();
    for n in 0..text_tokens {
        text.push_str(" word");
        events.push(json!({"type": "response.output_text.delta", "sequence_number": n,
            "item_id": message, "output_index": 0, "content_index": 0, "delta": " word", "logprobs": []}));
    }
    events.push(
        json!({"type": "response.output_item.done", "output_index": 0,
        "item": {"type": "message", "id": message, "role": "assistant",
            "content": [{"type": "output_text", "text": text, "annotations": []}]}}),
    );
    events.push(json!({"type": "response.output_item.added", "output_index": 1,
        "item": {"type": "function_call", "id": call, "call_id": "call_1", "name": "apply_patch", "arguments": ""}}));
    let mut arguments = String::new();
    for n in 0..call_tokens {
        let delta = match n {
            0 => "{\"patch\":\"",
            n if n == call_tokens - 1 => "\"}",
            _ => "ab\\n",
        };
        arguments.push_str(delta);
        events.push(
            json!({"type": "response.function_call_arguments.delta", "sequence_number": n,
            "item_id": call, "output_index": 1, "delta": delta}),
        );
    }
    let item = json!({"type": "function_call", "id": call, "call_id": "call_1",
        "name": "apply_patch", "arguments": arguments});
    events.push(json!({"type": "response.output_item.done", "output_index": 1, "item": item}));
    events.push(json!({"type": "response.completed", "response": {
        "output": [{"type": "message", "id": message, "content": [{"type": "output_text", "text": text}]}, item],
        "usage": {"input_tokens": 9, "output_tokens": cap, "total_tokens": 9 + u64::from(cap)}}}));
    let stream: Vec<u8> = events
        .iter()
        .flat_map(|event| format!("data: {event}\n\n").into_bytes())
        .collect();
    assert!(stream.len() <= hellas_adaptors::MAX_SSE_RESPONSE_BYTES);

    let provider = Arc::new(hellas_executor::MockFetchProvider::new(
        responses_contract().unwrap().manifest_id(),
    ));
    provider.insert(
        "account",
        "responses",
        serde_json::to_vec(&upstream).unwrap(),
        stream.chunks(64 * 1024).map(<[u8]>::to_vec),
    );
    let open = move |_: &crate::FetchRoute, _: &hellas_rpc::FetchContract| {
        Ok(crate::FetchRouteEntry::new(
            provider.clone(),
            Arc::new(OpenAiResponsesAdaptorFactory::new()?),
            Default::default(),
        )?)
    };
    let signer = Arc::new(hellas_auth::ProducerSigningKey::generate());
    let context = hellas_channel::test_support::context();
    let ready = backend
        .open_fetch(
            signer.clone(),
            hellas_channel::test_support::context(),
            Some(&open),
        )
        .await
        .unwrap();
    let crate::gateway_work::BackendState::Fetch { execution, .. } = ready.state else {
        panic!("a Fetch backend")
    };
    let input = crate::gateway_work::WorkRequest::Fetch(hellas_gateway::WorkFetchRequest {
        service: "account".into(),
        method: "responses".into(),
        body: serde_json::to_vec(&request).unwrap(),
    })
    .admitted(
        &policy,
        Default::default(),
        hellas_rpc::Assurance::ProducerSigned,
        true,
    )
    .unwrap();
    let completed = crate::execution::local::run(
        &execution,
        input.content(),
        &input,
        &policy,
        &signer,
        &context,
        None,
        &crate::execution::stop_on(std::future::pending()),
        Default::default(),
    )
    .await
    .unwrap();
    let output = hellas_rpc::protocol::invocation::fetch::decode_output(
        &completed.output,
        &signer.public_key(),
    )
    .unwrap();
    let (payloads, terminal) = output.output_event_payloads();
    assert_eq!(
        payloads.len() as u32,
        cap + 2,
        "deltas, the call's start and end"
    );
    assert!(matches!(
        hellas_rpc::fetch::decode_fetch_terminal_payload(terminal).unwrap(),
        hellas_rpc::fetch::FetchTerminalPayload::Finished { usage: Some(usage), .. }
            if usage.output_tokens == Some(u64::from(cap))
    ));
}
