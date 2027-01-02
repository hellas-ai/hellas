//! Fetch is one application inside the generic paid invocation and result records.
//! The inner request nonce and outer invocation nonce are fixed for these vectors.
use hellas_auth::ProducerSigningKey;
use hellas_channel::{
    job,
    model::work::{
        PaidChannel, PaidChannelPolicy, PaidWorkError, PrivateRecord, WorkAuthorization,
        WorkResult, WorkResultOutcome, check_result, next_payment, private_policy_commitment,
        result_digest, validate_payment, work_id,
    },
    test_support::channel::paid_terminal_result,
};
use hellas_kernel::{
    BlockHeight, ChannelTerms, EdgeId, NetworkId, Parties, PartyKeys, Secp256k1Signer, Side,
};
use hellas_rpc::fetch::{
    build_input_events_with_retention, encode_fetch_event_payload, input_canonicalization,
};
use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent, OutputEvent};
use hellas_rpc::{
    Assurance, ContentId, InputEventEnvelope, InputTranscriptBuilder, Operation,
    OutputEventEnvelope, Retention,
    protocol::invocation::{
        Admission, InvocationPolicy, Limits, PreparedInvocation,
        fetch::{
            self as invocation_fetch, FetchAdmission, FetchLimits, FetchRoutePolicy, RouteError,
        },
        output::{FailureReason, InvocationOutput, Outcome},
    },
    scheme_id,
};
const NETWORK: &str = "test-network";
const OTHER_NETWORK: &str = "other-network";
const SALT: [u8; 32] = [0x5a; 32];
const NONCE: [u8; 32] = [7; 32];
const PROPOSAL_NONCE: u64 = 0x0102_0304_0506_0708;
const SERVICE: &str = "openai";
const METHOD: &str = "responses";
/// An HTTP request whose body is `{"model":"gpt-5.2","input":"paid fetch"}`.
const REQUEST_BODY: &[u8] = br#"{"url":"https://api.openai.com/v1/responses","method":"POST","headers":[],"body_base64":"eyJtb2RlbCI6ImdwdC01LjIiLCJpbnB1dCI6InBhaWQgZmV0Y2gifQ==","tls":{"roots":{"mode":"web_pki"},"spki_sha256":[]},"max_response_bytes":4096}"#;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn network() -> NetworkId {
    NetworkId::new(NETWORK).expect("legal network id")
}

fn client() -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([3; 32]).expect("legal scalar")
}

fn provider() -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([4; 32]).expect("legal scalar")
}

fn caller_key() -> ProducerSigningKey {
    ProducerSigningKey::from_secret_bytes([3; 32]).expect("legal scalar")
}

fn producer_key() -> ProducerSigningKey {
    ProducerSigningKey::from_secret_bytes([4; 32]).expect("legal scalar")
}

fn channel_policy() -> PaidChannelPolicy {
    PaidChannelPolicy::one_way(700, 800)
}

fn payment_terms() -> ChannelTerms {
    let sides = [(1_000_000, 100, 0, 0), (0, 900, 250, 500)].map(
        |(cap, deposit, violation, job_price_max)| hellas_kernel::SideTerms {
            cap,
            deposit,
            penalty: hellas_kernel::Penalty {
                understate: 10,
                violation,
                miss: 2,
            },
            route: hellas_kernel::PenaltyRoute {
                award: deposit,
                remainder: None,
            },
            job_price_max,
        },
    );
    ChannelTerms {
        parties: Parties::new(
            PartyKeys::sole(client().party_key()),
            PartyKeys::sole(provider().party_key()),
        ),
        horizon: BlockHeight::new(5_000),
        timing: hellas_kernel::ChannelTiming {
            admission: 100,
            dispatch: 25,
            delivery: 25,
            grace: 50,
            response: 8,
            filing: 1,
            evidence: 151,
        },
        side: sides,
        fee_payer: Side::A,
        private_policy_commitment: private_policy_commitment(network(), &SALT, &channel_policy()),
    }
}

fn channel() -> PaidChannel {
    PaidChannel::new(
        network(),
        EdgeId::from_bytes([0xe1; 32]),
        payment_terms(),
        &SALT,
        channel_policy(),
    )
    .expect("terms that commit to this credit policy")
}

fn channel_on(network: NetworkId, edge: EdgeId) -> PaidChannel {
    let terms = ChannelTerms {
        private_policy_commitment: hellas_channel::model::work::private_policy_commitment(
            network,
            &SALT,
            &channel_policy(),
        ),
        ..payment_terms()
    };
    PaidChannel::new(network, edge, terms, &SALT, channel_policy())
        .expect("terms that commit to this credit policy")
}

fn environment() -> hellas_rpc::FetchContract {
    hellas_rpc::FetchContract::http().unwrap()
}

fn route() -> FetchRoutePolicy {
    FetchRoutePolicy::sealed_route(SERVICE, METHOD).expect("a legal route")
}

fn anchor() -> hellas_kernel::WorkAnchor {
    hellas_channel::test_support::channel::anchor_at(1_000)
}

fn signed_input(
    key: &ProducerSigningKey,
    assurance: Assurance,
    environment: ContentId,
    service: &str,
    method: &str,
    body: &[u8],
) -> Vec<InputEventEnvelope> {
    let mut builder = InputTranscriptBuilder::new(
        scheme_id(Operation::Fetch, assurance),
        key,
        input_canonicalization(),
    );
    builder
        .push("assurance", vec![assurance.to_byte()])
        .unwrap();
    builder
        .push("execution.environment", environment.as_bytes().to_vec())
        .unwrap();
    builder.push("request.nonce", NONCE.to_vec()).unwrap();
    builder
        .push("service", service.as_bytes().to_vec())
        .unwrap();
    builder.push("method", method.as_bytes().to_vec()).unwrap();
    builder
        .push(
            "request.retain",
            vec![u8::from(Retention::Ephemeral.should_retain())],
        )
        .unwrap();
    builder.push("request.body", body.to_vec()).unwrap();
    builder.push("request.target", vec![0]).unwrap();
    builder.push("input.end", Vec::new()).unwrap();
    builder.finish().unwrap().0
}

fn input_events() -> Vec<InputEventEnvelope> {
    signed_input(
        &caller_key(),
        Assurance::ProducerSigned,
        environment().manifest_id(),
        SERVICE,
        METHOD,
        REQUEST_BODY,
    )
}

fn head_payload() -> Vec<u8> {
    encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(
        HttpResponseEvent::Head {
            dropped_non_ascii: false,
            status: 200,
            headers: vec![("content-type".into(), "text/plain".into())],
        },
    )))
    .expect("a legal event payload")
}

fn event_payload(body: &str) -> Vec<u8> {
    use base64::Engine as _;
    encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(
        HttpResponseEvent::Body {
            base64: base64::engine::general_purpose::STANDARD.encode(body),
        },
    )))
    .expect("a legal event payload")
}

fn terminal_payload() -> Vec<u8> {
    hellas_rpc::fetch::encode_http_terminal(hellas_rpc::output::HttpFraming::Length)
        .expect("a legal terminal payload")
}

fn fixed_price() -> u64 {
    250
}

fn fetch_policy() -> InvocationPolicy {
    InvocationPolicy {
        admissions: vec![Admission::Fetch {
            admission: FetchAdmission {
                resource: None,
                contract: environment(),
                route: route(),
                limits: FetchLimits {
                    max_request_body_bytes: 4096,
                    max_output_events: 64,
                    max_spool_bytes: 65536,
                    max_encoded_result_frame: 262144,
                    max_encoded_prepared_input: 1048576,
                },
            },
        }],
        limits: Limits {
            max_upload_bytes: 1048576,
            max_output_bytes: 1048576,
            max_steps: 1,
            execution_timeout_ms: 60000,
        },
    }
}
fn prepare(events: &[InputEventEnvelope], policy: &InvocationPolicy) -> PreparedInvocation {
    invocation_fetch::prepare(
        events,
        &environment(),
        producer_key().public_key(),
        policy.canonical_bytes().unwrap(),
        NONCE,
    )
    .unwrap()
}
fn bundle() -> PreparedInvocation {
    prepare(&input_events(), &fetch_policy())
}
fn propose(
    channel: &PaidChannel,
    policy: &InvocationPolicy,
    input: &PreparedInvocation,
) -> WorkAuthorization {
    let mut authorization = job::propose(
        channel,
        Side::B,
        &fetch_policy(),
        fixed_price(),
        &bundle(),
        PROPOSAL_NONCE,
        anchor(),
    )
    .unwrap();
    authorization.work_policy_digest =
        job::policy_digest(channel.network(), channel.id(), policy).unwrap();
    authorization.input_content = hellas_channel::model::work::work_content(
        hellas_rpc::ContentRef::for_bytes(&input.canonical_bytes().unwrap()),
    );
    authorization.prepared_input_digest = job::prepared_input_digest(channel, input).unwrap();
    authorization.request_commitment = input.request.commitment().unwrap().digest();
    if let Ok(facts) = policy.admit(input, &caller_key().public_key()) {
        authorization.route_commitment = facts.fetch().unwrap().commitment().unwrap();
    }
    authorization.environment_commitment = input.request.execution_environment.digest();
    authorization
}
fn authorization() -> WorkAuthorization {
    propose(&channel(), &fetch_policy(), &bundle())
}
fn output() -> InvocationOutput {
    invocation_fetch::output(
        &[
            head_payload(),
            event_payload("paid "),
            event_payload("fetch"),
        ],
        &terminal_payload(),
    )
    .unwrap()
}
fn output_transcript(input: &PreparedInvocation) -> Vec<OutputEventEnvelope> {
    output()
        .sign(&input.request, &producer_key(), 1024)
        .unwrap()
        .into_events()
}
fn result(
    input: &PreparedInvocation,
    events: &[OutputEventEnvelope],
) -> Result<WorkResult, PaidWorkError> {
    paid_terminal_result(
        &channel(),
        &propose(&channel(), &fetch_policy(), input),
        &fetch_policy(),
        input,
        events,
    )
}

#[test]
fn golden_fetch_invocation_digests_are_pinned() {
    let input = bundle();
    let a = authorization();
    let transcript = output_transcript(&input);
    let r = result(&input, &transcript).unwrap();
    let values = [
        (
            "policy",
            job::policy_digest(network(), channel().id(), &fetch_policy())
                .unwrap()
                .to_string(),
        ),
        (
            "prepared",
            job::prepared_input_digest(&channel(), &input)
                .unwrap()
                .to_string(),
        ),
        (
            "request",
            hex(input.request.commitment().unwrap().as_bytes()),
        ),
        ("work", work_id(&channel(), &a).to_string()),
        ("terminal", hex(r.terminal_transcript_commitment.as_bytes())),
        ("output", r.canonical_output_digest.to_string()),
        (
            "transcript",
            hellas_channel::model::work::rpc_content(r.transcript_content)
                .id()
                .to_string(),
        ),
        ("result", result_digest(&channel(), &r).to_string()),
    ];
    let expected = [
        "b51eb0f3a2ef39f8046d644993ddc9847c986904fadac8d8216f0a9327891fa0",
        "4206ffbd8055d39523b28f71b59dc6c129008ab491b8e05b9be74c622ea4304a",
        "dcf5f84e8fe9f756cde91e514beae852d96df47de16768477e6d46470c7ce30a",
        "8968cd64595ecf213582f00cec1675e23f9829e7a8239a38e9bdcd9f411fe775",
        "7e2d72e969948b4cf5d226a8557723ab708cbf3b72d9c3aa7e3fbab6f11436e9",
        "4baef3099d6e3cb63880a62398a338286d4fd0672f902caa59579b5262a69bb1",
        "7b53ef2c47247e822db81b74656f8e4072c318d2d832cc8a9711e4c1b1fea664",
        "c0826ad27132c07a702ce219ee20d4ae847363de2c93afecb21b2494b4cad078",
    ];
    assert_eq!(
        values.iter().map(|(_, v)| v.as_str()).collect::<Vec<_>>(),
        expected
    );
    // Reconstruct each channel-bound preimage with the format's network prefix
    // and hash it in one pass, independently of the paid-channel digest helpers.
    for (domain, body, pinned) in [
        (
            "hellas.work.invocation-policy.v1",
            fetch_policy().canonical_bytes().unwrap(),
            expected[0],
        ),
        (
            "hellas.work.prepared-input.v1",
            input.canonical_bytes().unwrap(),
            expected[1],
        ),
        ("hellas.work.paid-job-authorize.v5", a.encode(), expected[3]),
        ("hellas.work.paid-job-result.v2", r.encode(), expected[7]),
    ] {
        let mut preimage = domain.as_bytes().to_vec();
        preimage.push(NETWORK.len() as u8);
        preimage.extend_from_slice(NETWORK.as_bytes());
        preimage.extend_from_slice(channel().id().as_bytes());
        preimage.extend_from_slice(&body);
        assert_eq!(hellas_auth::Digest::hash(&preimage).to_string(), pinned);
    }
    assert_eq!(WorkResult::decode(&r.encode()).unwrap(), r);
    assert_eq!(
        check_result(&channel(), r.work_id, &r).unwrap(),
        result_digest(&channel(), &r)
    );
}

#[test]
fn prepared_fetch_input_is_reproducible_and_rejects_noncanonical_or_over_budget_bytes() {
    let input = bundle();
    let bytes = input.canonical_bytes().unwrap();
    assert_eq!(
        PreparedInvocation::from_canonical_bytes(&bytes, bytes.len()).unwrap(),
        input
    );
    assert!(PreparedInvocation::from_canonical_bytes(&bytes, bytes.len() - 1).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(PreparedInvocation::from_canonical_bytes(&trailing, trailing.len()).is_err());
    for len in 0..bytes.len() {
        assert!(PreparedInvocation::from_canonical_bytes(&bytes[..len], bytes.len()).is_err());
    }
    let mut fields = serde_json::to_value(&input).unwrap();
    fields["unknown"] = serde_json::json!(true);
    assert!(serde_json::from_value::<PreparedInvocation>(fields).is_err());
}

#[test]
fn policy_fields_and_route_are_bound_to_owner_authorization() {
    let base = fetch_policy();
    let a = authorization();
    let mut variants = Vec::new();
    for field in [
        "max_upload_bytes",
        "max_output_bytes",
        "max_steps",
        "execution_timeout_ms",
    ] {
        let mut value = serde_json::to_value(&base).unwrap();
        let n = value["limits"][field].as_u64().unwrap();
        value["limits"][field] = serde_json::json!(n + 1);
        variants.push(serde_json::from_value::<InvocationPolicy>(value).unwrap());
    }
    for field in [
        "max_request_body_bytes",
        "max_output_events",
        "max_spool_bytes",
        "max_encoded_result_frame",
        "max_encoded_prepared_input",
    ] {
        let mut value = serde_json::to_value(&base).unwrap();
        let n = value["admissions"][0]["admission"]["limits"][field]
            .as_u64()
            .unwrap();
        value["admissions"][0]["admission"]["limits"][field] = serde_json::json!(n + 1);
        variants.push(serde_json::from_value::<InvocationPolicy>(value).unwrap());
    }
    let mut changed = base.clone();
    let Admission::Fetch { admission } = &mut changed.admissions[0] else {
        unreachable!()
    };
    admission.route = FetchRoutePolicy::sealed_route("other", METHOD).unwrap();
    variants.push(changed);
    assert_eq!(variants.len(), 10);
    for policy in variants {
        assert_ne!(
            job::policy_digest(network(), channel().id(), &policy).unwrap(),
            a.work_policy_digest
        );
        assert!(job::check_authorization(&channel(), &a, &policy, fixed_price(), 900).is_err());
    }
}

#[test]
fn every_common_and_fetch_bound_rejects_zero() {
    let base = fetch_policy();
    base.validate().unwrap();
    for field in [
        "max_upload_bytes",
        "max_output_bytes",
        "max_steps",
        "execution_timeout_ms",
    ] {
        let mut value = serde_json::to_value(&base).unwrap();
        value["limits"][field] = serde_json::json!(0);
        assert!(
            serde_json::from_value::<InvocationPolicy>(value)
                .unwrap()
                .validate()
                .is_err()
        );
    }
    for field in [
        "max_request_body_bytes",
        "max_output_events",
        "max_spool_bytes",
        "max_encoded_result_frame",
        "max_encoded_prepared_input",
    ] {
        let mut value = serde_json::to_value(&base).unwrap();
        value["admissions"][0]["admission"]["limits"][field] = serde_json::json!(0);
        assert!(
            serde_json::from_value::<InvocationPolicy>(value)
                .unwrap()
                .validate()
                .is_err()
        );
    }
}

#[test]
fn request_caller_assurance_route_contract_and_retention_are_checked() {
    let policy = fetch_policy();
    let good = bundle();
    let a = authorization();
    assert!(job::check_paid_input(&channel(), &a, &policy, &good).is_ok());
    for events in [
        signed_input(
            &producer_key(),
            Assurance::ProducerSigned,
            environment().manifest_id(),
            SERVICE,
            METHOD,
            REQUEST_BODY,
        ),
        signed_input(
            &caller_key(),
            Assurance::ProducerSigned,
            environment().manifest_id(),
            "other",
            METHOD,
            REQUEST_BODY,
        ),
        signed_input(
            &caller_key(),
            Assurance::ProducerSigned,
            environment().manifest_id(),
            SERVICE,
            "other",
            REQUEST_BODY,
        ),
        signed_input(
            &caller_key(),
            Assurance::ProducerSigned,
            environment().manifest_id(),
            SERVICE,
            METHOD,
            &serde_json::to_vec(&"x".repeat(4097)).unwrap(),
        ),
    ] {
        let input = prepare(&events, &policy);
        let auth = propose(&channel(), &policy, &input);
        assert!(job::check_paid_input(&channel(), &auth, &policy, &input).is_err());
    }
    let retained = build_input_events_with_retention(
        hellas_rpc::fetch::FetchTarget::Generic,
        SERVICE,
        METHOD,
        REQUEST_BODY,
        environment().manifest_id(),
        Assurance::ProducerSigned,
        &caller_key(),
        Retention::Retain,
    )
    .unwrap();
    assert!(
        invocation_fetch::prepare(
            &retained,
            &environment(),
            producer_key().public_key(),
            policy.canonical_bytes().unwrap(),
            NONCE
        )
        .is_err()
    );
    let foreign = signed_input(
        &caller_key(),
        Assurance::ProducerSigned,
        ContentId::from_bytes([9; 32]),
        SERVICE,
        METHOD,
        REQUEST_BODY,
    );
    assert!(
        invocation_fetch::prepare(
            &foreign,
            &environment(),
            producer_key().public_key(),
            policy.canonical_bytes().unwrap(),
            NONCE
        )
        .is_err()
    );
    let mut forged = good.clone();
    forged.request.retain = true;
    let auth = propose(&channel(), &policy, &forged);
    assert!(job::check_paid_input(&channel(), &auth, &policy, &forged).is_err());
}

#[test]
fn records_do_not_cross_channels_or_networks() {
    let here = channel();
    let input = bundle();
    let a = authorization();
    let r = result(&input, &output_transcript(&input)).unwrap();
    for other in [
        channel_on(network(), EdgeId::from_bytes([0xe2; 32])),
        channel_on(NetworkId::new(OTHER_NETWORK).unwrap(), here.edge()),
    ] {
        assert_ne!(work_id(&here, &a), work_id(&other, &a));
        assert_ne!(result_digest(&here, &r), result_digest(&other, &r));
        assert!(job::check_authorization(&other, &a, &fetch_policy(), fixed_price(), 900).is_err());
        assert!(job::check_paid_input(&other, &a, &fetch_policy(), &input).is_err());
    }
}

#[test]
fn terminal_refusals_reject_missing_wrong_request_wrong_provider_and_incomplete_chains() {
    let input = bundle();
    let good = output_transcript(&input);
    assert!(result(&input, &good).is_ok());
    assert!(result(&input, &[]).is_err());
    assert!(result(&input, &good[..good.len() - 1]).is_err());
    let mut other = input.request.clone();
    other.nonce[0] ^= 1;
    assert!(
        result(
            &input,
            &output().sign(&other, &producer_key(), 1024).unwrap()
        )
        .is_err()
    );
    other.runner_public_key = caller_key().public_key();
    assert!(result(&input, &output().sign(&other, &caller_key(), 1024).unwrap()).is_err());
    let mut corrupted = good;
    corrupted[0] = output().sign(&other, &caller_key(), 1024).unwrap()[0].clone();
    assert!(result(&input, &corrupted).is_err());
}

#[test]
fn paid_fetch_result_cannot_downgrade_the_signed_assurance() {
    let events = signed_input(
        &caller_key(),
        Assurance::AppleAppAttest,
        environment().manifest_id(),
        SERVICE,
        METHOD,
        REQUEST_BODY,
    );
    let input = prepare(&events, &fetch_policy());
    let mut weaker = input.request.clone();
    weaker.assurance = Assurance::ProducerSigned;
    assert!(
        result(
            &input,
            &output().sign(&weaker, &producer_key(), 1024).unwrap()
        )
        .is_err()
    );
    assert!(result(&input, &output_transcript(&input)).is_ok());
}

#[test]
fn artifact_chunk_boundaries_preserve_normalized_output_but_bind_exact_transcript() {
    let input = bundle();
    let out = output();
    let one = out.sign(&input.request, &producer_key(), 1024).unwrap();
    let many = out.sign(&input.request, &producer_key(), 7).unwrap();
    let a = result(&input, &one).unwrap();
    let b = result(&input, &many).unwrap();
    assert_eq!(a.canonical_output_digest, b.canonical_output_digest);
    assert_ne!(
        a.terminal_transcript_commitment,
        b.terminal_transcript_commitment
    );
    assert_ne!(a.transcript_content, b.transcript_content);
    let changed = invocation_fetch::output(
        &[head_payload(), event_payload("other")],
        &terminal_payload(),
    )
    .unwrap();
    let c = result(
        &input,
        &changed.sign(&input.request, &producer_key(), 1024).unwrap(),
    )
    .unwrap();
    assert_ne!(a.canonical_output_digest, c.canonical_output_digest);
}

#[test]
fn fetch_result_pays_through_the_shared_ledger() {
    let channel = channel();
    let authorization = authorization();
    let input = bundle();
    let result = result(&input, &output_transcript(&input)).unwrap();
    let (certificate, binding) = next_payment(&channel, &authorization, &result, 0).unwrap();
    assert_eq!(certificate.cumulative, 250);
    assert_eq!(binding.work_id, work_id(&channel, &authorization));
    assert_eq!(binding.result_digest, result_digest(&channel, &result));
    assert_eq!(binding.certificate_digest, certificate.digest(network()));
    validate_payment(&channel, 0, &authorization, &result, &binding, &certificate).unwrap();
}

#[test]
fn failed_terminals_are_authenticated_but_never_payable() {
    let input = bundle();
    let failed = InvocationOutput {
        outcome: Outcome::Failed(FailureReason::Execution),
        artifacts: vec![],
        metadata: hellas_rpc::JsonBytes(vec![]),
    };
    let transcript = failed.sign(&input.request, &producer_key(), 1024).unwrap();
    let r = result(&input, &transcript).unwrap();
    assert_eq!(r.outcome, WorkResultOutcome::Failed);
    assert!(next_payment(&channel(), &authorization(), &r, 0).is_err());
}

#[test]
fn the_real_input_constructor_passes_the_whole_pipeline() {
    let events = build_input_events_with_retention(
        hellas_rpc::fetch::FetchTarget::Generic,
        SERVICE,
        METHOD,
        REQUEST_BODY,
        environment().manifest_id(),
        Assurance::ProducerSigned,
        &caller_key(),
        Retention::Ephemeral,
    )
    .unwrap();
    let input = prepare(&events, &fetch_policy());
    let a = propose(&channel(), &fetch_policy(), &input);
    job::check_authorization(
        &channel(),
        &a,
        &fetch_policy(),
        fixed_price(),
        anchor().height.get(),
    )
    .unwrap();
    job::check_paid_input(&channel(), &a, &fetch_policy(), &input).unwrap();
    assert_eq!(
        result(&input, &output_transcript(&input)).unwrap().work_id,
        work_id(&channel(), &a)
    );
}

#[test]
fn golden_route_body_encodings_are_pinned() {
    // ["hellas.work.fetch-route.sealed.v1", "openai", "responses"]: a
    // three-element array, the 33-byte schema, the two route components.
    let sealed = route().canonical_body_bytes();
    assert_eq!(
        hex(&sealed),
        concat!(
            "83",   // array(3)
            "7821", // str(33)
            "68656c6c61732e776f726b2e66657463682d726f7574652e7365616c65642e7631",
            "66",                 // str(6)
            "6f70656e6169",       // "openai"
            "69",                 // str(9)
            "726573706f6e736573", // "responses"
        )
    );
    assert_eq!(
        FetchRoutePolicy::from_canonical_body_bytes(&sealed),
        Ok(route())
    );

    // ["hellas.work.fetch-route.open.v1", 1, ["api.openai.com"]]: the pin
    // as the integer 1, and one host.
    let open = FetchRoutePolicy::open_fetch(true, vec!["api.openai.com".to_string()]);
    let open_bytes = open.canonical_body_bytes();
    assert_eq!(
        hex(&open_bytes),
        concat!(
            "83",   // array(3)
            "781f", // str(31)
            "68656c6c61732e776f726b2e66657463682d726f7574652e6f70656e2e7631",
            "01",                           // require_spki_pin = true
            "81",                           // array(1)
            "6e",                           // str(14)
            "6170692e6f70656e61692e636f6d", // "api.openai.com"
        )
    );
    assert_eq!(
        FetchRoutePolicy::from_canonical_body_bytes(&open_bytes),
        Ok(open)
    );
}

#[test]
fn route_policy_refusals() {
    let sealed = route().canonical_body_bytes();

    // MUTATION: an unknown schema tag.
    let unknown_schema = {
        let mut body = Vec::new();
        body.push(0x83);
        body.extend_from_slice(&[0x78, 0x21]);
        body.extend_from_slice(b"hellas.work.fetch-route.sealed.v9");
        body.extend_from_slice(&sealed[sealed.len() - 17..]);
        body
    };
    assert!(unknown_schema.len() == sealed.len());
    assert!(
        FetchRoutePolicy::from_canonical_body_bytes(&unknown_schema)
            .expect_err("an unknown schema must not parse")
            .to_string()
            .contains("unexpected fetch route schema tag")
    );

    // MUTATION: the array shortened to two elements.
    let mut short = sealed.clone();
    short[0] = 0x82;
    assert!(
        FetchRoutePolicy::from_canonical_body_bytes(&short)
            .expect_err("a shortened array must not parse")
            .to_string()
            .contains("expected array length 3, got 2")
    );

    // MUTATION: a trailing byte.
    let mut trailing = sealed.clone();
    trailing.push(0);
    assert!(
        FetchRoutePolicy::from_canonical_body_bytes(&trailing)
            .expect_err("a trailing byte must not parse")
            .to_string()
            .contains("trailing bytes")
    );

    // MUTATION: the pin spelled as the integer 2.
    let mut bad_pin =
        FetchRoutePolicy::open_fetch(true, Vec::<String>::new()).canonical_body_bytes();
    let pin = bad_pin.len() - 2; // [schema, pin, empty array]: pin is third from last
    assert_eq!(bad_pin[pin], 1);
    bad_pin[pin] = 2;
    assert!(
        FetchRoutePolicy::from_canonical_body_bytes(&bad_pin)
            .expect_err("a pin of 2 must not parse")
            .to_string()
            .contains("require_spki_pin must be 0 or 1")
    );

    // MUTATION: an empty service in the constructor and in a body.
    assert!(matches!(
        FetchRoutePolicy::sealed_route("", METHOD),
        Err(RouteError::EmptyService)
    ));
    assert!(matches!(
        FetchRoutePolicy::sealed_route(SERVICE, ""),
        Err(RouteError::EmptyMethod)
    ));
    let overlong = "x".repeat(hellas_rpc::fetch::MAX_FETCH_ROUTE_COMPONENT_BYTES + 1);
    assert!(matches!(
        FetchRoutePolicy::sealed_route(&overlong, METHOD),
        Err(RouteError::RouteComponentLimit {
            field: "service",
            ..
        })
    ));
    let mut empty_service = sealed.clone();
    let service_at = empty_service.len() - "openai".len() - "responses".len() - 2;
    empty_service[service_at] = 0x60; // str(0)
    let mut shortened = empty_service[..service_at + 1].to_vec();
    shortened.extend_from_slice(&empty_service[service_at + 1 + "openai".len()..]);
    assert!(
        FetchRoutePolicy::from_canonical_body_bytes(&shortened)
            .expect_err("an empty service must not parse")
            .to_string()
            .contains("fetch service is empty")
    );

    // The allowlist is a set: the constructor sorts and deduplicates, so
    // the canonical body of a shuffled, doubled list is the same bytes.
    let shuffled = FetchRoutePolicy::open_fetch(
        false,
        vec![
            "b.example".to_string(),
            "a.example".to_string(),
            "b.example".to_string(),
        ],
    );
    let sorted = FetchRoutePolicy::open_fetch(
        false,
        vec!["a.example".to_string(), "b.example".to_string()],
    );
    assert_eq!(shuffled, sorted);
}

/// A paid Responses operation sold by a credentialed resource.
fn responses_policy() -> InvocationPolicy {
    let mut operation = hellas_fetch::resource::Operation::profiled(
        "/v1/responses",
        hellas_fetch::profile::Profile::OpenaiResponsesV1 {
            max_output_tokens: 64,
        },
        4096,
    );
    operation.replace = vec!["authorization".into()];
    operation.max_response_bytes = 4096;
    let mut policy = fetch_policy();
    let Admission::Fetch { admission } = &mut policy.admissions[0] else {
        unreachable!()
    };
    admission.resource = Some(Box::new(invocation_fetch::SharedResource {
        resource: hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"responses")),
        terms: hellas_fetch::HttpResource {
            origin: "https://api.openai.com".into(),
            tls: Some(hellas_fetch::HttpTls {
                roots: hellas_fetch::HttpTrustRoots::WebPki,
                spki_sha256: vec![],
            }),
            operations: vec![operation],
        },
    }));
    policy
}

/// The fixed price is paid exactly when the outcome classifier's row pays:
/// a completed response with usage and a buyer's own 400 pay; a
/// credential refusal, a rate limit, a server error and an exhausted
/// account pay nothing, though each is a well-framed signed HTTP response.
/// A gzip 400 is never decoded, so it cannot show the buyer caused it and
/// pays nothing.
#[test]
fn a_paid_fetch_pays_the_fixed_price_only_when_its_outcome_row_pays() {
    use base64::Engine as _;
    let policy = responses_policy();
    let Admission::Fetch { admission } = &policy.admissions[0] else {
        unreachable!()
    };
    let resource = admission.resource.as_ref().unwrap().resource;
    let body = br#"{"model":"gpt-5.2","input":"paid fetch","max_output_tokens":16,"store":false}"#;
    let request = hellas_fetch::http::HttpFetchRequest {
        url: "https://api.openai.com/v1/responses".into(),
        method: "POST".into(),
        headers: vec![
            ("content-type".into(), "application/json".into()),
            ("accept-encoding".into(), "identity".into()),
        ],
        body_base64: base64::engine::general_purpose::STANDARD.encode(body),
        tls: Some(hellas_fetch::HttpTls {
            roots: hellas_fetch::HttpTrustRoots::WebPki,
            spki_sha256: vec![],
        }),
        max_response_bytes: 4096,
    };
    let events = build_input_events_with_retention(
        hellas_rpc::fetch::FetchTarget::Resource {
            resource,
            operation: 0,
        },
        SERVICE,
        METHOD,
        &serde_json::to_vec(&request).unwrap(),
        environment().manifest_id(),
        Assurance::ProducerSigned,
        &caller_key(),
        Retention::Ephemeral,
    )
    .unwrap();
    let input = prepare(&events, &policy);
    let authorization = propose(&channel(), &policy, &input);
    let invalid = r#"{"error":{"code":"invalid_value","message":"bad"}}"#;
    for (status, encoding, response, payable) in [
        (
            200,
            "identity",
            r#"{"status":"completed","usage":{"input_tokens":3,"output_tokens":2}}"#,
            true,
        ),
        (400, "identity", invalid, true),
        (400, "gzip", invalid, false),
        (
            401,
            "identity",
            r#"{"error":{"code":"invalid_api_key"}}"#,
            false,
        ),
        (
            429,
            "identity",
            r#"{"error":{"code":"rate_limit_exceeded"}}"#,
            false,
        ),
        (
            500,
            "identity",
            r#"{"error":{"code":"server_error"}}"#,
            false,
        ),
        (
            402,
            "identity",
            r#"{"error":{"message":"payment required"}}"#,
            false,
        ),
        (
            429,
            "identity",
            r#"{"error":{"code":"insufficient_quota"}}"#,
            false,
        ),
    ] {
        let head = encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(
            HttpResponseEvent::Head {
                dropped_non_ascii: false,
                status,
                headers: vec![
                    ("content-type".into(), "application/json".into()),
                    ("content-encoding".into(), encoding.into()),
                ],
            },
        )))
        .unwrap();
        let bytes = if encoding == "gzip" {
            use std::io::Write as _;
            let mut gzip =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            gzip.write_all(response.as_bytes()).unwrap();
            gzip.finish().unwrap()
        } else {
            response.as_bytes().to_vec()
        };
        let body = encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(
            HttpResponseEvent::Body {
                base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
            },
        )))
        .unwrap();
        let mut output = invocation_fetch::output(&[head, body], &terminal_payload()).unwrap();
        let signed = |output: &InvocationOutput| {
            let transcript = output.sign(&input.request, &producer_key(), 4096).unwrap();
            paid_terminal_result(&channel(), &authorization, &policy, &input, &transcript).unwrap()
        };
        let result = signed(&output);
        assert_eq!(
            result.outcome,
            if payable {
                WorkResultOutcome::Finished
            } else {
                WorkResultOutcome::Failed
            },
            "{status} {encoding} {response}"
        );
        let payment = next_payment(&channel(), &authorization, &result, 0);
        assert_eq!(
            payment.map(|(certificate, _)| certificate.cumulative).ok(),
            payable.then_some(fixed_price()),
            "{status} {encoding} {response}"
        );
        // The same answer from a provider that stopped the job is free.
        output.outcome = Outcome::Failed(FailureReason::Cancelled);
        output.metadata = hellas_rpc::JsonBytes(vec![]);
        assert_eq!(signed(&output).outcome, WorkResultOutcome::Failed);
    }
}
