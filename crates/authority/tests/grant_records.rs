#[path = "../../attestation/tests/fixtures/apple.rs"]
mod device;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hellas_admission::Revision;
use hellas_auth::PublicKey;
use hellas_auth::authority::{GrantId, UnixMillis};
use hellas_authority::model::grant::records::verify_software_enrollment;
use hellas_channel::test_support::{channel_client, principal, software_enrollment};
use hellas_kernel::NetworkId;
use hellas_rpc::*;
use std::num::NonZeroU64;
use {
    hellas_authority::model::grant::records::*, hellas_authority::model::grant::*,
    hellas_rpc::protocol::invocation::InvocationPolicy, hellas_rpc::protocol::invocation::fetch::*,
};
fn resource() -> hellas_fetch::HttpResource {
    let mut chat = hellas_fetch::resource::Operation::profiled(
        "/v1/chat/completions",
        hellas_fetch::profile::Profile::OpenaiChatV1 {
            max_output_tokens: 16,
        },
        4096,
    );
    chat.max_response_bytes = 4096;
    chat.replace = vec!["authorization".into()];
    hellas_fetch::HttpResource {
        origin: "https://glm.lan:8443".into(),
        tls: Some(hellas_fetch::HttpTls {
            roots: hellas_fetch::HttpTrustRoots::Certificates {
                der_base64: vec![STANDARD.encode(b"fixture DER")],
            },
            spki_sha256: vec![],
        }),
        operations: vec![chat],
    }
}

fn terms(policy: &mut GrantPolicy) -> &mut hellas_fetch::HttpResource {
    match &mut policy.invocation_policy.admissions[0] {
        hellas_rpc::protocol::invocation::Admission::Fetch { admission } => {
            &mut admission.resource.as_mut().unwrap().terms
        }
        _ => unreachable!(),
    }
}

fn https_offer() -> Offer {
    let network = NetworkId::new("grant-fixture").unwrap();
    let provider = software_enrollment(1, [1; 32]);
    let client_principal = principal(2).0;
    let route = FetchRoutePolicy::sealed_route("http", "request").unwrap();
    let resource_id =
        hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"test resource"));
    let policy = GrantPolicy {
        backend_evaluator: None,
        config_change: Default::default(),
        resource: resource_id,
        account: hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"test account")),
        revision: hellas_admission::Revision(1),
        name: "glm".into(),
        invocation_policy: InvocationPolicy {
            admissions: vec![hellas_rpc::protocol::invocation::Admission::Fetch {
                admission: FetchAdmission {
                    resource: Some(Box::new(SharedResource {
                        resource: resource_id,
                        terms: resource(),
                    })),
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
        pricing: hellas_admission::Pricing {
            revision: hellas_admission::Revision(1),
            rates: None,
        },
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
fn signed_model_policy_is_authenticated() {
    let mut offer = https_offer();
    terms(&mut offer.grant.policies[0]).operations[0].models = Some(vec!["model-a".into()].into());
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
    terms(&mut offer.grant.policies[0]).operations[0]
        .replace
        .clear();
    offer.grant.validate().unwrap();
}
