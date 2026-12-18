//! Job checks against a provider channel policy, which needs the paid fixture.
use crate::job::Job;
use hellas_auth::{ProducerSigningKey, PublicKey};
use hellas_rpc::{Assurance, FetchContract, protocol::invocation::InvocationPolicy};

fn fetch() -> Job {
    Job::fetch(hellas_rpc::fetch::FetchTarget::Generic,
20, FetchContract::http().unwrap(), "http".into(), "request".into(),
        br#"{"url":"https://example.test/path","method":"GET","tls":{"roots":{"mode":"web_pki"}},"max_response_bytes":4096}"#.to_vec(),
        Assurance::ProducerSigned).unwrap()
}

fn http_policy(max_encoded_prepared_input: u32, max_upload_bytes: u64) -> InvocationPolicy {
    use hellas_rpc::protocol::invocation::{
        Admission, Limits,
        fetch::{FetchAdmission, FetchLimits, FetchRoutePolicy},
    };
    InvocationPolicy {
        admissions: vec![Admission::Fetch {
            admission: FetchAdmission {
                resource: None,
                contract: FetchContract::http().unwrap(),
                route: FetchRoutePolicy::open_fetch(false, vec![]),
                limits: FetchLimits {
                    max_request_body_bytes: 4096,
                    max_output_events: 64,
                    max_spool_bytes: 65536,
                    max_encoded_result_frame: 65536,
                    max_encoded_prepared_input,
                },
            },
        }],
        limits: Limits {
            max_upload_bytes,
            max_output_bytes: 65536,
            max_steps: 1,
            execution_timeout_ms: 60_000,
        },
    }
}

fn runner() -> PublicKey {
    ProducerSigningKey::from_secret_bytes([0x22; 32])
        .unwrap()
        .public_key()
}

#[test]
fn fetch_unsigned_preflight_checks_the_worst_nonce_encoded_byte_ceiling() {
    let job = fetch();
    let mut expected = crate::test_support::PaidFixture::new().policy;
    expected.fixed_price = job.price();
    let actual = job
        .prepare(
            &ProducerSigningKey::generate(),
            [255; 32],
            runner(),
            &http_policy(60_000, 60_000),
        )
        .unwrap()
        .canonical_bytes()
        .unwrap()
        .len();
    for nonce in [0, 23, 24, 255] {
        let measured = job
            .prepare(
                &ProducerSigningKey::generate(),
                [nonce; 32],
                runner(),
                &http_policy(60_000, 60_000),
            )
            .unwrap()
            .canonical_bytes()
            .unwrap()
            .len();
        assert!(measured <= actual, "nonce {nonce} encodes past the ceiling");
    }
    // The policy is part of the encoded input: measure with a limit that
    // encodes at the same width as the ceiling under test.
    assert!((256..60_000).contains(&actual));
    let actual_u32: u32 = actual.try_into().unwrap();
    expected.invocation_policy = http_policy(actual_u32, 60_000);
    job.check_policy(&expected).unwrap();
    expected.invocation_policy = http_policy(actual_u32 - 1, 60_000);
    assert!(job.check_policy(&expected).is_err());
    expected.invocation_policy = http_policy(actual_u32, (actual - 1) as u64);
    assert!(
        job.check_policy(&expected).is_err(),
        "uncached upload must fit before funding"
    );
}
