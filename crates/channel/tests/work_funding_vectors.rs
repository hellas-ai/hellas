//! Fixed V2 encodings assembled field-by-field.
use hellas_auth::Digest;
use hellas_auth::authority::{GrantId, NodeKey, PrincipalId, ResourceId, Revision, UnixMillis};
use hellas_channel::job;
use hellas_channel::model::grant::*;
use hellas_channel::model::work::{
    JobPaymentPolicy, PrivateRecord, WorkAuthorization, job_payment_policy_digest,
};
use hellas_kernel::{
    BlockHeight, NetworkId, PayloadHash, WorkAnchor, WorkContentRef, WorkRetention,
};
use hellas_rpc::protocol::invocation::{Admission, InvocationPolicy, Limits, compute};
use hellas_rpc::{ContentId, RequestCommitment};
fn network() -> NetworkId {
    NetworkId::new("funding-v2").unwrap()
}
fn channel() -> Digest {
    Digest::from_bytes([0xaa; 32])
}
fn d(n: u8) -> Digest {
    Digest::from_bytes([n; 32])
}
fn c(n: u8) -> ContentId {
    ContentId::from_bytes([n; 32])
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
const INVOCATION: &str = "82781b68656c6c61732e696e766f636174696f6e2e706f6c6963792e7632a2666c696d697473a4696d61785f73746570731a090a0b0c706d61785f6f75747075745f62797465731a05060708706d61785f75706c6f61645f62797465731a0102030474657865637574696f6e5f74696d656f75745f6d731a111213146a61646d697373696f6e7381a2646b696e6467636f6d70757465696576616c7561746f72781a68656c6c61732f636174656e612d646661643837343338303138";
const PAYMENT: &str = "010b0102030405060708";
const PAID: &str = "0121010101010101010101010101010101010101010101010101010101010101010106060606060606060606060606060606060606060606060606060606060606060707070707070707070707070707070707070707070707070707070707070707606060606060606060606060606060606060606060606060606060606060606061626364656667680808080808080808080808080808080808080808080808080808080808080808010203040506070811121314151617180b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b09090909090909090909090909090909090909090909090909090909090909090a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d3132333435363738212223242526272801";
const GRANT: &str = "010a01010101010101010101010101010101010101010101010101010101010101010f0f0f0f0f0f0f0f0202020202020202020202020202020203030303030303030d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d04040404040404040e0e0e0e0e0e0e0e05050505050505050505050505050505050505050505050505050505050505056060606060606060606060606060606060606060606060606060606060606060616263646566676806060606060606060606060606060606060606060606060606060606060606060707070707070707080808080808080809090909090909090909090909090909090909090909090909090909090909090a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0b0b0b0b0b0b0b0b0c0c0c0c0c0c0c0c";

fn invocation() -> InvocationPolicy {
    InvocationPolicy {
        admissions: vec![Admission::evaluator(compute::EVALUATOR.into())],
        limits: Limits {
            max_upload_bytes: 0x01020304,
            max_output_bytes: 0x05060708,
            max_steps: 0x090a0b0c,
            execution_timeout_ms: 0x11121314,
        },
    }
}
fn payment() -> JobPaymentPolicy {
    JobPaymentPolicy {
        fixed_price: 0x0102030405060708,
    }
}
fn paid() -> WorkAuthorization {
    WorkAuthorization {
        channel_id: d(1),
        work_policy_digest: d(6),
        payment_policy_digest: d(7),
        input_content: WorkContentRef {
            id: d(0x60),
            bytes: 0x6162636465666768,
        },
        prepared_input_digest: d(8),
        proposal_nonce: 0x0102030405060708,
        anchor: WorkAnchor {
            height: BlockHeight::new(0x1112131415161718),
            payload: PayloadHash::from_bytes([11; 32]),
        },
        request_commitment: d(9),
        environment_commitment: d(10),
        route_commitment: d(12),
        contract_commitment: d(13),
        max_transcript_bytes: 0x3132333435363738,
        price: 0x2122232425262728,
        retention: WorkRetention::Retain,
    }
}
fn grant() -> GrantJobAuthorizationV1 {
    GrantJobAuthorizationV1 {
        channel_id: ChannelId(d(1)),
        generation: 0x0f0f0f0f0f0f0f0f,
        grant_id: GrantId([2; 16]),
        grant_revision: Revision(0x0303030303030303),
        resource_id: ResourceId(d(13)),
        resource_revision: Revision(0x0404040404040404),
        pricing_revision: Revision(0x0e0e0e0e0e0e0e0e),
        work_policy_digest: d(5),
        input_content: hellas_rpc::ContentRef::new(c(0x60), 0x6162636465666768),
        prepared_input_digest: d(6),
        proposal_nonce: 0x0707070707070707,
        acceptance_deadline_ms: UnixMillis(0x0808080808080808),
        request_commitment: RequestCommitment::from_digest(d(9)),
        environment_commitment: c(10),
        terminal_deadline_ms: UnixMillis(0x0b0b0b0b0b0b0b0b),
        delivery_deadline_ms: UnixMillis(0x0c0c0c0c0c0c0c0c),
    }
}
fn record<R: PrivateRecord + std::fmt::Debug + PartialEq>(value: R, expected: &str, length: usize) {
    let golden = bytes(expected);
    assert_eq!(R::ENCODED_SIZE, length);
    assert_eq!(value.encode(), golden);
    assert_eq!(R::decode(&golden).unwrap(), value);
    for tag in 0..=255 {
        if tag == golden[1] {
            continue;
        }
        let mut wrong = golden.clone();
        wrong[1] = tag;
        assert!(R::decode(&wrong).is_err(), "accepted tag {tag}");
    }
    let mut extra = golden.clone();
    extra.push(0);
    assert!(R::decode(&extra).is_err());
    for length in 0..golden.len() {
        assert!(R::decode(&golden[..length]).is_err());
    }
    let mut version = golden;
    version[0] = 2;
    assert!(R::decode(&version).is_err());
}
#[test]
fn record_bytes_and_all_envelopes_are_pinned() {
    assert_eq!(hex(&invocation().canonical_bytes().unwrap()), INVOCATION);
    record(payment(), PAYMENT, 10);
    record(paid(), PAID, 363);
    record(grant(), GRANT, 314);
}
#[test]
fn obsolete_authorization_widths_and_policy_tags_are_refused() {
    for size in [330, 402] {
        let mut old = bytes(PAID);
        old.resize(size, 0);
        assert!(WorkAuthorization::decode(&old).is_err());
    }
    for tag in [1, 2, 5, 6, 7] {
        let mut wrong = bytes(PAID);
        wrong[1] = tag;
        assert!(WorkAuthorization::decode(&wrong).is_err());
    }
}
#[test]
fn independent_preimages_match_the_versioned_digest_domains() {
    let cases = [
        (
            "invocation",
            "hellas.work.invocation-policy.v1",
            INVOCATION,
            channel(),
            job::policy_digest(network(), channel(), &invocation()).unwrap(),
        ),
        (
            "payment",
            "hellas.work.job-payment-policy.v3",
            PAYMENT,
            channel(),
            job_payment_policy_digest(network(), channel(), &payment()),
        ),
        (
            "paid",
            "hellas.work.paid-job-authorize.v3",
            PAID,
            channel(),
            paid().work_id(network(), channel()),
        ),
        (
            "grant",
            "hellas.work.grant-job-authorize.v1",
            GRANT,
            d(1),
            grant_work_id(network(), &grant()),
        ),
    ];
    for (name, domain, encoded, channel, actual) in cases {
        // Assemble without any production record encoder, network encoder or digest helper.
        let mut preimage = domain.as_bytes().to_vec();
        preimage.extend_from_slice(b"\x0afunding-v2");
        preimage.extend_from_slice(channel.as_bytes());
        preimage.extend_from_slice(&bytes(encoded));
        let expected = hellas_xet::XetHash::hash(&preimage);
        assert_eq!(actual.as_bytes(), expected.as_bytes());
        let golden = match name {
            "invocation" => "d869f09279c7867908b9f15e78461c67a5b0c3813b4c3e6d04f1478bd4f425bd",
            "grant" => "95e0601f3319c852f7a7f1dcc25954fbd89d3d7cc3bd0fa84c9c01c223d9e75e",
            _ => continue,
        };
        assert_eq!(hex(expected.as_bytes()), golden);
        assert_eq!(hex(actual.as_bytes()), golden);
    }
}
fn principal(seed: u8) -> PrincipalId {
    let passkey = hellas_kernel::SoftPasskey::from_secret_scalar([seed; 32]).unwrap();
    PrincipalId::from_public_key(hellas_auth::PublicKey::P256(passkey.party_key().to_bytes()))
        .unwrap()
}
fn node(seed: u8) -> NodeKey {
    let key = hellas_auth::ProducerSigningKey::from_secret_bytes([0x40 + seed; 32]).unwrap();
    NodeKey::from_public_key(key.public_key()).unwrap()
}
#[test]
fn grant_channel_separates_every_identity_and_generation() {
    let derive = |network, p, g, c, n, generation| {
        grant_channel_id(
            network,
            ContentId::from_bytes([p; 32]),
            GrantId([g; 16]),
            ChannelClient {
                principal: principal(c),
                node: node(n),
            },
            generation,
        )
    };
    let expected = derive(network(), 1, 2, 3, 4, 5);
    for other in [
        derive(NetworkId::new("other").unwrap(), 1, 2, 3, 4, 5),
        derive(network(), 2, 2, 3, 4, 5),
        derive(network(), 1, 3, 3, 4, 5),
        derive(network(), 1, 2, 4, 4, 5),
        // Two devices of one principal never share a channel.
        derive(network(), 1, 2, 3, 5, 5),
        derive(network(), 1, 2, 3, 4, 6),
    ] {
        assert_ne!(other, expected);
    }
    let mut preimage = b"hellas.work.grant-channel.v4\x0afunding-v2".to_vec();
    preimage.extend_from_slice(&[1; 32]);
    preimage.extend_from_slice(&[2; 16]);
    preimage.push(hellas_auth::SignatureKind::P256.to_byte());
    preimage.extend_from_slice(principal(3).as_bytes());
    preimage.push(hellas_auth::SignatureKind::Secp256k1.to_byte());
    preimage.extend_from_slice(node(4).as_bytes());
    preimage.extend_from_slice(&5u64.to_be_bytes());
    assert_eq!(
        expected.0.as_bytes(),
        hellas_xet::XetHash::hash(&preimage).as_bytes()
    );
    assert_eq!(
        hex(expected.0.as_bytes()),
        "eedd2dc11a1e59965735c9c52b7d67e65eec0b529feee3a49eb7b6dd09a777a8"
    );
}
#[test]
fn a_zero_payment_term_is_rejected_independently_of_application_bounds() {
    payment().check().unwrap();
    assert!(JobPaymentPolicy { fixed_price: 0 }.check().is_err());
}

#[test]
fn payment_and_work_policy_commitments_are_independent_signed_fields() {
    let first = paid().work_id(network(), channel());
    let mut changed = paid();
    changed.payment_policy_digest = d(80);
    assert_ne!(first, changed.work_id(network(), channel()));
    changed = paid();
    changed.work_policy_digest = d(80);
    assert_ne!(first, changed.work_id(network(), channel()));
    assert_ne!(
        first,
        paid().work_id(NetworkId::new("other").unwrap(), channel())
    );
    assert_ne!(first, paid().work_id(network(), d(80)));
}

#[test]
fn grant_generation_and_price_revision_are_signed_and_old_width_is_rejected() {
    let first = grant();
    let mut changed = first;
    changed.pricing_revision.0 += 1;
    assert_ne!(
        grant_work_id(network(), &first),
        grant_work_id(network(), &changed)
    );
    changed = first;
    changed.generation += 1;
    assert_ne!(
        grant_work_id(network(), &first),
        grant_work_id(network(), &changed)
    );
    let mut old = bytes(GRANT);
    old.drain(34..42);
    assert_eq!(old.len(), 306);
    assert!(GrantJobAuthorizationV1::decode(&old).is_err());
}
