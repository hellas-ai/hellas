#[path = "../../attestation/tests/fixtures/apple.rs"]
mod device;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hellas_admission::Revision;
use hellas_auth::PublicKey;
use hellas_auth::authority::{GrantId, UnixMillis};
use hellas_authority::model::grant::records::verify_software_enrollment;
use hellas_channel::test_support::{channel_client, principal, software_enrollment};
use hellas_fetch::dialect::Dialect;
use hellas_fetch::http::HttpFetchRequest;
use hellas_fetch::template::TemplateError;
use hellas_kernel::NetworkId;
use hellas_rpc::*;
use std::num::NonZeroU64;
use {
    hellas_authority::model::grant::records::*, hellas_authority::model::grant::resource::*,
    hellas_authority::model::grant::*, hellas_rpc::protocol::invocation::InvocationPolicy,
    hellas_rpc::protocol::invocation::fetch::*,
};
fn resource() -> HttpResource {
    HttpResource {
        queries: Default::default(),
        origin: "https://glm.lan:8443".into(),
        paths: vec!["/v1/chat/completions".into()],
        methods: vec!["POST".into()],
        account_backed: true,
        tls: Some(hellas_fetch::HttpTls {
            roots: hellas_fetch::HttpTrustRoots::Certificates {
                der_base64: vec![STANDARD.encode(b"fixture DER")],
            },
            spki_sha256: vec![],
        }),
        dialect: Dialect::OpenaiChat,
        quirks: Default::default(),
        max_output_tokens: 16,
        max_response_bytes: 4096,
        model_policy: None,
    }
}
fn request(body: serde_json::Value) -> HttpFetchRequest {
    let r = resource();
    HttpFetchRequest {
        url: format!("{}{}", r.origin, r.paths[0]),
        method: "POST".into(),
        headers: vec![],
        body_base64: STANDARD.encode(serde_json::to_vec(&body).unwrap()),
        tls: r.tls,
        max_response_bytes: r.max_response_bytes,
    }
}

#[test]
fn grants_only_accept_exact_queries_on_their_configured_paths() {
    let mut resource = resource();
    let mut request = request(serde_json::json!({"max_tokens": 4}));
    let url = request.url.clone();
    request.url = format!("{url}?format=raw");
    assert_eq!(
        resource.prepare(&mut request),
        Err(TemplateError::PathMethod)
    );

    resource
        .queries
        .insert(resource.paths[0].clone(), vec!["format=raw".into()]);
    resource.validate().unwrap();
    assert_eq!(resource.prepare(&mut request), Ok(4));
    assert_eq!(resource.matches(&request), Ok(4));
    for suffix in ["", "?format=other", "?format=raw&extra=1", "?format=%72aw"] {
        request.url = format!("{url}{suffix}");
        assert_eq!(resource.matches(&request), Err(TemplateError::PathMethod));
    }
    resource
        .queries
        .insert("/other".into(), vec!["format=raw".into()]);
    assert!(resource.validate().is_err());
}
#[test]
fn signed_template_is_exact_and_only_client_repairs_generation() {
    let r = resource();
    r.validate().unwrap();
    let mut req = request(serde_json::json!({"stream":true,"messages":[]}));
    assert_eq!(r.matches(&req), Err(TemplateError::GenerationCap));
    assert_eq!(r.prepare(&mut req), Ok(16));
    assert_eq!(r.matches(&req), Ok(16));
    let body: serde_json::Value = serde_json::from_slice(&req.body().unwrap()).unwrap();
    assert_eq!(body["stream_options"]["include_usage"], true);
    for (field, expected) in [
        (0, TemplateError::Origin),
        (1, TemplateError::PathMethod),
        (2, TemplateError::Tls),
        (3, TemplateError::Headers),
    ] {
        let mut altered = req.clone();
        match field {
            0 => altered.url = "https://elsewhere.lan/v1/chat/completions".into(),
            1 => altered.method = "GET".into(),
            2 => altered.tls.as_mut().unwrap().roots = hellas_fetch::HttpTrustRoots::WebPki,
            _ => altered
                .headers
                .push(("authorization".into(), "caller-key".into())),
        };
        assert_eq!(r.matches(&altered), Err(expected));
    }
    for body in [
        serde_json::json!({"max_tokens":17}),
        serde_json::json!({"max_tokens":4,"n":2}),
        serde_json::json!({"max_tokens":4,"max_completion_tokens":8}),
        serde_json::json!({"stream":true,"stream_options":null}),
    ] {
        let mut req = request(body);
        let before = req.clone();
        assert!(r.prepare(&mut req).is_err());
        assert_eq!(req, before);
    }
}
/// A Messages body is capped by `max_tokens`, and a stream needs no repair:
/// it always reports usage.
#[test]
fn messages_requests_cap_max_tokens() {
    let mut r = resource();
    r.paths = vec!["/v1/messages".into()];
    r.dialect = Dialect::AnthropicMessages;
    let mut req = request(serde_json::json!({"stream":true,"messages":[]}));
    req.url = format!("{}/v1/messages", r.origin);
    assert_eq!(r.matches(&req), Err(TemplateError::GenerationCap));
    assert_eq!(r.prepare(&mut req), Ok(16));
    let body: serde_json::Value = serde_json::from_slice(&req.body().unwrap()).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"stream":true,"messages":[],"max_tokens":16})
    );
    let mut over = req.clone();
    over.body_base64 = STANDARD.encode(br#"{"max_tokens":17}"#);
    assert_eq!(r.prepare(&mut over), Err(TemplateError::GenerationCap));
}
/// A metered Messages grant refuses server tools that bill the owner more
/// than tokens, and tool types it does not know.
#[test]
fn messages_refuse_fee_bearing_server_tools() {
    use hellas_fetch::template::FeeBearingTool;
    use serde_json::json;
    let mut r = resource();
    r.paths = vec!["/v1/messages".into()];
    r.dialect = Dialect::AnthropicMessages;
    let fee = |tool| Err(TemplateError::FeeBearingTool(tool));
    for (tool, expected) in [
        (json!({"name":"lookup","input_schema":{}}), Ok(4)),
        (
            json!({"type":"custom","name":"lookup","input_schema":{}}),
            Ok(4),
        ),
        (json!({"type":"bash_20250124","name":"bash"}), Ok(4)),
        (
            json!({"type":"text_editor_20250728","name":"str_replace_based_edit_tool"}),
            Ok(4),
        ),
        (
            json!({"type":"web_fetch_20250910","name":"web_fetch"}),
            Ok(4),
        ),
        (
            json!({"type":"web_search_20250305","name":"web_search"}),
            fee(FeeBearingTool::WebSearch),
        ),
        (
            json!({"type":"code_execution_20250825","name":"code_execution"}),
            fee(FeeBearingTool::CodeExecution),
        ),
        (
            json!({"type":"future_tool_20990101","name":"x"}),
            fee(FeeBearingTool::Unrecognised),
        ),
    ] {
        let mut req = request(json!({"max_tokens":4,"messages":[],"tools":[tool.clone()]}));
        req.url = format!("{}/v1/messages", r.origin);
        assert_eq!(r.matches(&req), expected, "{tool}");
    }
}
fn https_offer() -> Offer {
    let network = NetworkId::new("grant-fixture").unwrap();
    let provider = software_enrollment(1, [1; 32]);
    let client_principal = principal(2).0;
    let route = FetchRoutePolicy::sealed_route("http", "request").unwrap();
    let policy = GrantPolicy {
        backend_evaluator: None,
        config_change: Default::default(),
        resource: hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"test resource")),
        account: hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"test account")),
        revision: hellas_admission::Revision(1),
        name: "glm".into(),
        invocation_policy: InvocationPolicy {
            admissions: vec![hellas_rpc::protocol::invocation::Admission::Fetch {
                admission: FetchAdmission {
                    resource: None,
                    contract: hellas_rpc::FetchContract::http().unwrap(),
                    route,
                    limits: FetchLimits {
                        max_request_body_bytes: 4096,
                        max_output_events: 64,
                        max_spool_bytes: 131072,
                        max_encoded_result_frame: 131072,
                        max_encoded_prepared_input: 65536,
                    },
                },
            }],
            limits: hellas_rpc::protocol::invocation::Limits {
                max_upload_bytes: 65536,
                max_output_bytes: 65536,
                max_steps: 128,
                execution_timeout_ms: 10_000,
            },
        },
        http: Some(resource()),
        pricing: hellas_admission::Pricing {
            revision: hellas_admission::Revision(1),
            rates: None,
        },
        responses: None,
    };
    let grant = GrantDef {
        id: GrantId([7; 16]),
        revision: Revision(1),
        policies: vec![policy],
        budget: budget::BudgetNode::Subject {
            pool: budget::PoolId([1; 16]),
            subject: client_principal,
        },
        max_job_millis: NonZeroU64::new(10000).unwrap(),
        enabled: true,
        allow_account_backed: true,
    };
    Offer {
        network,
        provider: provider.clone(),
        grant,
        generation: 0,
        sequence: 1,
        valid_until: UnixMillis(2000),
        addresses: vec![],
    }
}
#[test]
fn contact_proof_offer_signature_and_actor_channel_binding_are_not_advisory() {
    let key = principal(1).1;
    let provider = software_enrollment(1, [1; 32]);
    let (client_principal, _) = principal(2);
    let client = software_enrollment(2, [2; 32]);
    let (stranger, _) = principal(3);
    let mut bad = client.clone();
    bad.genesis.statement.transport_public_key = PublicKey::Ed25519([9; 32]);
    assert!(matches!(
        verify_software_enrollment(&bad),
        Err(GrantError::Signature)
    ));
    let network = NetworkId::new("grant-fixture").unwrap();
    let offer = https_offer();
    let signed = SignedOffer::sign(offer, &key).unwrap();
    let mut empty = signed.offer().clone();
    empty.grant.policies.clear();
    assert_eq!(SignedOffer::sign(empty, &key), Err(GrantError::Limits));
    let bytes = signed.encode().unwrap();
    assert_eq!(
        SignedOffer::decode(&bytes, UnixMillis(1000)).unwrap(),
        signed
    );
    let client_channel = channel_client(client_principal);
    assert_eq!(
        signed.offer().channel(client_channel),
        grant_channel_id(
            network,
            provider.content_id(),
            GrantId([7; 16]),
            client_channel,
            0
        )
    );

    let locator = standing::StandingLocator {
        provider: provider.content_id(),
        grant: GrantId([7; 16]),
        client: client_channel,
        generation: 9,
    };
    let encoded = locator.encode();
    // The principal and the node key travel with their curve tags.
    assert_eq!(encoded.len(), 124);
    assert_eq!(encoded[48], hellas_auth::SignatureKind::P256.to_byte());
    assert_eq!(encoded[49..82], client_principal.as_bytes()[..]);
    assert_eq!(encoded[82], hellas_auth::SignatureKind::Secp256k1.to_byte());
    assert_eq!(encoded[83..116], client_channel.node.as_bytes()[..]);
    assert_eq!(encoded[116..], 9u64.to_be_bytes());
    assert_eq!(
        standing::StandingLocator::decode(&encoded).unwrap(),
        locator
    );
    assert!(standing::StandingLocator::decode(&encoded[..123]).is_err());
    let mut invalid = encoded.to_vec();
    invalid.push(0);
    assert!(standing::StandingLocator::decode(&invalid).is_err());
    let mut invalid = encoded;
    invalid[48] = hellas_auth::SignatureKind::Secp256k1.to_byte();
    assert_eq!(
        standing::StandingLocator::decode(&invalid),
        Err(GrantError::UnsupportedKey)
    );
    let mut invalid = encoded;
    invalid[49..82].fill(0);
    assert_eq!(
        standing::StandingLocator::decode(&invalid),
        Err(GrantError::UnsupportedKey)
    );
    let mut invalid = encoded;
    invalid[82] = hellas_auth::SignatureKind::P256.to_byte();
    assert_eq!(
        standing::StandingLocator::decode(&invalid),
        Err(GrantError::UnsupportedKey)
    );
    let mut invalid = encoded;
    invalid[83..116].fill(0);
    assert_eq!(
        standing::StandingLocator::decode(&invalid),
        Err(GrantError::UnsupportedKey)
    );
    assert_eq!(
        SignedOffer::decode(&bytes, UnixMillis(1000)).unwrap(),
        signed
    );
    assert_ne!(
        signed.offer().channel(channel_client(stranger)),
        signed.offer().channel(client_channel)
    );
    // The same principal on another device opens another channel.
    assert_ne!(
        signed.offer().channel(ChannelClient {
            principal: client_principal,
            node: hellas_auth::authority::NodeKey::from_public_key(principal(4).1.public_key())
                .unwrap(),
        }),
        signed.offer().channel(client_channel)
    );
    assert_eq!(
        SignedOffer::decode(&bytes, UnixMillis(2000)),
        Err(GrantError::Expired)
    );
    let owner = owner_grant_id(network, provider.content_id(), client_principal);
    assert_ne!(
        owner,
        owner_grant_id(network, client.content_id(), principal(1).0)
    );
    assert_ne!(
        owner,
        owner_grant_id(
            NetworkId::new("different").unwrap(),
            provider.content_id(),
            client_principal
        )
    );
}

#[test]
fn available_renderer_is_signed_independently_of_a_model_only_rule() {
    use hellas_rpc::protocol::invocation::{Admission, Match};
    let mut offer = https_offer();
    let policy = &mut offer.grant.policies[0];
    assert!(
        serde_json::to_value(&*policy)
            .unwrap()
            .get("backend_evaluator")
            .is_none()
    );
    policy.backend_evaluator = Some("provider-cuda".into());
    assert!(policy.validate().is_err());
    policy.http = None;
    let rule = Match {
        model: Some(ContentId::hash(b"model")),
        ..Default::default()
    };
    policy.invocation_policy.admissions = vec![Admission::Compute(rule.clone())];
    let signed = SignedOffer::sign(offer, &principal(1).1).unwrap();
    let decoded = SignedOffer::decode(&signed.encode().unwrap(), UnixMillis(1000)).unwrap();
    let policy = &decoded.offer().grant.policies[0];
    assert_eq!(policy.render_evaluators(), ["provider-cuda"].into());
    assert_eq!(
        policy.invocation_policy.admissions,
        [Admission::Compute(rule)]
    );
}

#[test]
fn obsolete_invocation_policy_offer_is_refused() {
    // Captured from the legacy signer, not constructed using the current policy types.
    let bytes = include_bytes!("fixtures/legacy-https-offer.cbor");
    assert_eq!(
        ContentId::hash(bytes).to_string(),
        "407ab41916d8b50b93e8bb85e088a8ef6284c464db4103534f77144644659d41"
    );
    assert_eq!(
        SignedOffer::decode(bytes, UnixMillis(1000)),
        Err(GrantError::Malformed)
    );
}

#[test]
fn duplicate_request_fields_cannot_bypass_a_token_cap() {
    let resource = resource();
    for body in [
        r#"{"max_tokens":1000000,"max_tokens":4}"#,
        r#"{"max_tokens":4,"stream":true,"stream_options":{"include_usage":false,"include_usage":true}}"#,
    ] {
        let mut signed = request(serde_json::json!({}));
        signed.body_base64 = STANDARD.encode(body);
        assert_eq!(resource.matches(&signed), Err(TemplateError::Malformed));
        let original = signed.clone();
        assert_eq!(resource.prepare(&mut signed), Err(TemplateError::Malformed));
        assert_eq!(signed, original);
    }
}

#[test]
fn signed_http_models_are_exact_path_specific_and_bounded() {
    let mut policy = resource();
    policy.paths.push("/health".into());
    policy.methods.push("GET".into());
    policy.model_policy = Some(vec![PathModelPolicy {
        path: policy.paths[0].clone(),
        models: vec!["model-a".into(), "model-b".into()],
    }]);
    policy.validate().unwrap();
    let allowed = request(serde_json::json!({"model":"model-a", "max_tokens":4}));
    assert_eq!(policy.matches(&allowed), Ok(4));
    for body in [
        serde_json::json!({"model":"other", "max_tokens":4}),
        serde_json::json!({"max_tokens":4}),
        serde_json::json!({"model":4, "max_tokens":4}),
    ] {
        assert_eq!(policy.matches(&request(body)), Err(TemplateError::Model));
    }
    let mut duplicate = allowed.clone();
    duplicate.body_base64 =
        STANDARD.encode(br#"{"model":"other","model":"model-a","max_tokens":4}"#);
    assert_eq!(policy.matches(&duplicate), Err(TemplateError::Malformed));
    let mut health = allowed.clone();
    health.url = format!("{}/health", policy.origin);
    health.method = "GET".into();
    health.body_base64.clear();
    assert_eq!(policy.matches(&health), Ok(0));
    let mut invalid = policy.clone();
    invalid.model_policy.as_mut().unwrap()[0]
        .models
        .push("model-a".into());
    assert_eq!(invalid.validate(), Err(TemplateError::Model));
    let mut invalid = policy.clone();
    let duplicate_policy = invalid.model_policy.as_ref().unwrap()[0].clone();
    invalid
        .model_policy
        .as_mut()
        .unwrap()
        .push(duplicate_policy);
    assert_eq!(invalid.validate(), Err(TemplateError::Model));
    let mut invalid = policy.clone();
    invalid.model_policy.as_mut().unwrap()[0].models = vec!["x".repeat(257)];
    assert_eq!(invalid.validate(), Err(TemplateError::Model));
    let mut invalid = policy.clone();
    invalid.model_policy.as_mut().unwrap()[0].models = vec![String::new()];
    assert_eq!(invalid.validate(), Err(TemplateError::Model));
    let mut invalid = policy.clone();
    invalid.model_policy.as_mut().unwrap()[0].models =
        (0..129).map(|i| format!("model-{i}")).collect();
    assert_eq!(invalid.validate(), Err(TemplateError::Model));
    let mut invalid = policy.clone();
    invalid.model_policy.as_mut().unwrap()[0].path = "/not-allowed".into();
    assert_eq!(invalid.validate(), Err(TemplateError::Model));
}

#[test]
fn signed_http_models_decode_compressed_bodies_under_a_fixed_limit() {
    use std::io::Write;
    let mut policy = resource();
    policy.model_policy = Some(vec![PathModelPolicy {
        path: policy.paths[0].clone(),
        models: vec!["model-a".into()],
    }]);
    let body = br#"{"model":"model-a","max_tokens":4}"#;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(body).unwrap();
    for (encoding, bytes) in [
        ("gzip", gzip.finish().unwrap()),
        (
            "zstd",
            zstd::stream::encode_all(body.as_slice(), 1).unwrap(),
        ),
    ] {
        let mut req = request(serde_json::json!({}));
        req.headers
            .push(("content-encoding".into(), encoding.into()));
        req.body_base64 = STANDARD.encode(bytes);
        assert_eq!(policy.matches(&req), Ok(4));
        assert_eq!(policy.prepare(&mut req), Ok(4));
        assert!(
            req.headers
                .iter()
                .all(|(name, _)| name != "content-encoding")
        );
        assert_eq!(policy.matches(&req), Ok(4));
    }
    let oversized = vec![b'x'; 8 * 1024 * 1024 + 1];
    let mut req = request(serde_json::json!({}));
    req.headers.push(("content-encoding".into(), "zstd".into()));
    req.body_base64 = STANDARD.encode(zstd::stream::encode_all(oversized.as_slice(), 1).unwrap());
    assert_eq!(policy.matches(&req), Err(TemplateError::Malformed));
    req.headers[0].1 = "unknown".into();
    assert_eq!(policy.matches(&req), Err(TemplateError::Malformed));
}

#[test]
fn signed_model_policy_is_authenticated() {
    let mut offer = https_offer();
    let template = offer.grant.policies[0].http.as_mut().unwrap();
    template.model_policy = Some(vec![PathModelPolicy {
        path: template.paths[0].clone(),
        models: vec!["model-a".into()],
    }]);
    let signed = SignedOffer::sign(offer, &principal(1).1).unwrap();
    let mut bytes = signed.encode().unwrap();
    let position = bytes
        .windows(7)
        .position(|window| window == b"model-a")
        .unwrap();
    bytes[position..position + 7].copy_from_slice(b"model-b");
    assert!(SignedOffer::decode(&bytes, UnixMillis(1000)).is_err());
}

#[test]
fn device_enrollment_verifies_as_grant_provider() {
    verify_provider(&device::enrollment()).unwrap();
}

#[test]
fn contacts_explicitly_refuse_unsupported_roots_and_keys() {
    let valid = software_enrollment(1, [1; 32]);
    let mut unsupported = valid.clone();
    unsupported.genesis.statement.root_kind = RootKind::SecureEnclave;
    assert!(matches!(
        verify_software_enrollment(&unsupported),
        Err(GrantError::UnsupportedRoot)
    ));
    let mut unsupported = valid.clone();
    unsupported.genesis.root_proof = RootProof::AppleAppAttest(vec![]);
    assert!(matches!(
        verify_software_enrollment(&unsupported),
        Err(GrantError::UnsupportedRoot)
    ));
    for producer in [true, false] {
        let mut unsupported = valid.clone();
        if producer {
            unsupported.genesis.statement.producer_public_key = PublicKey::Ed25519([1; 32]);
        } else {
            unsupported.genesis.statement.transport_public_key =
                valid.genesis.statement.producer_public_key;
        }
        assert!(matches!(
            verify_software_enrollment(&unsupported),
            Err(GrantError::UnsupportedKey)
        ));
    }
}

#[test]
fn account_backed_resources_require_consent() {
    let mut offer = https_offer();
    offer.grant.allow_account_backed = false;
    assert_eq!(offer.grant.validate(), Err(GrantError::AccountBacked));
    offer.grant.policies[0]
        .http
        .as_mut()
        .unwrap()
        .account_backed = false;
    offer.grant.validate().unwrap();
}

#[test]
fn http_responses_accounting_refuses_fee_bearing_tools_and_account_containers() {
    use hellas_fetch::template::{FeeBearingTool, Fixed};
    use serde_json::json;

    let mut policy = resource();
    policy.paths = vec!["/v1/responses".into()];
    policy.dialect = Dialect::OpenaiResponses;
    for (tool, expected) in [
        (
            json!({"type":"web_search"}),
            Err(TemplateError::FeeBearingTool(FeeBearingTool::WebSearch)),
        ),
        (
            json!({"type":"shell","environment":{"type":"container_auto"}}),
            Err(TemplateError::FeeBearingTool(FeeBearingTool::HostedShell)),
        ),
        (
            json!({"type":"shell","environment":{"type":"container_reference","container_id":"cntr_fixture"}}),
            Err(TemplateError::Fixed(Fixed::AccountState)),
        ),
        (
            json!({"type":"shell","environment":{"type":"local"}}),
            Ok(4),
        ),
    ] {
        let mut request =
            request(json!({"store":false,"max_output_tokens":4,"tools":[tool.clone()]}));
        request.url = format!("{}{}", policy.origin, policy.paths[0]);
        assert_eq!(policy.matches(&request), expected, "{tool}");
    }
}
