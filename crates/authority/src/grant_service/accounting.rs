//! A grant settles a Fetch exchange through the outcome classifier: its
//! payment is the charge, and a request that does not count against quota is
//! charged nothing. Compute costs one request.
use crate::model::grant::{
    budget::{Charge, Meter, UsageObservation},
    records::GrantPolicy,
};
use crate::work_store::grant::store::{signed_request, unverified_charge};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hellas_fetch::http::HttpResponseEvent;
use hellas_fetch::outcome::{Ending, Health, Payment, classify};
use hellas_fetch::profile::Profile;
use hellas_fetch::usage::ExchangeReader;
use hellas_rpc::output::{AdaptorEvent, OutputEvent};
use hellas_rpc::protocol::invocation::output::{FailureReason, InvocationOutput, Outcome};

/// `reserved` is what admission reserved for the job.
pub(super) fn usage(
    policy: &GrantPolicy,
    domain: hellas_rpc::protocol::invocation::CapacityDomain,
    input: &hellas_rpc::protocol::invocation::PreparedInvocation,
    output: &InvocationOutput,
    provider: &hellas_auth::PublicKey,
    reserved: Charge,
) -> UsageObservation {
    let mut charge = Charge::default();
    charge.set(Meter::Requests, 1);
    if domain == hellas_rpc::protocol::invocation::CapacityDomain::Gpu {
        return UsageObservation::Observed(charge);
    }
    let Ok(profile) = profile(policy, input) else {
        return UsageObservation::BackendFault;
    };
    let mut reader = ExchangeReader::new(profile.as_ref());
    let Some(events) = events(output, provider) else {
        return unverified(policy, input, reserved);
    };
    for payload in &events {
        match hellas_rpc::fetch::decode_fetch_event_payload(payload) {
            Ok(OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Head {
                status,
                headers,
            }))) => reader.head(status, &headers),
            Ok(OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Body { base64 }))) => {
                let Ok(bytes) = STANDARD.decode(base64) else {
                    return unverified(policy, input, reserved);
                };
                reader.body(&bytes);
            }
            _ => return unverified(policy, input, reserved),
        }
    }
    let ending = match output.outcome {
        Outcome::Succeeded => Ending::Complete,
        Outcome::Failed(FailureReason::CallerLimit) => Ending::CallerLimit,
        Outcome::Failed(FailureReason::Unavailable) => Ending::Unreachable,
        Outcome::Failed(_) => Ending::Failed,
    };
    let outcome = classify(&reader.finish(ending));
    match outcome.payment {
        Payment::Usage(tokens) => {
            charge.set(Meter::InputTokens, tokens.input);
            charge.set(Meter::CachedInputTokens, tokens.cached);
            charge.set(Meter::CacheWriteTokens, tokens.cache_write);
            charge.set(Meter::OutputTokens, tokens.output);
            UsageObservation::Observed(charge)
        }
        Payment::RequestFee => UsageObservation::Observed(charge),
        Payment::Zero if outcome.health == Some(Health::Fault) => {
            UsageObservation::Unverified(charge)
        }
        // Until quota and payment are separate meters, a counted request is
        // rated at the policy's Requests price.
        Payment::Zero if outcome.quota => UsageObservation::Observed(charge),
        Payment::Zero => UsageObservation::Observed(Charge::default()),
    }
}

/// The profile of the operation the signed request matched; none for
/// generic egress or an unprofiled operation.
fn profile(
    policy: &GrantPolicy,
    input: &hellas_rpc::protocol::invocation::PreparedInvocation,
) -> Result<Option<Profile>, ()> {
    let Some(resource) = policy.http() else {
        return Ok(None);
    };
    let Some(request) = signed_request(policy, input).map_err(|_| ())? else {
        return Ok(None);
    };
    let selected = resource.select(&request).map_err(|_| ())?;
    Ok(resource.operations[selected.operation].profile.clone())
}

/// A job that produced no verified result at all.
pub(super) fn unverified(
    policy: &GrantPolicy,
    input: &hellas_rpc::protocol::invocation::PreparedInvocation,
    reserved: Charge,
) -> UsageObservation {
    match unverified_charge(policy, input, reserved) {
        Ok(Some(charge)) => UsageObservation::Unverified(charge),
        _ => UsageObservation::BackendFault,
    }
}

/// The signed response events: all of them for a success, else the
/// readable prefix a failed execution carries.
fn events(output: &InvocationOutput, provider: &hellas_auth::PublicKey) -> Option<Vec<Vec<u8>>> {
    if output.is_success() {
        let response =
            hellas_rpc::protocol::invocation::fetch::decode_output(output, provider).ok()?;
        return Some(response.output_event_payloads().0.to_vec());
    }
    let [artifact] = output.artifacts.as_slice() else {
        return Some(vec![]);
    };
    if artifact.name != hellas_rpc::protocol::invocation::fetch::RESPONSE_EVENTS
        || artifact.format != hellas_rpc::protocol::invocation::fetch::RESPONSE_EVENTS_FORMAT
    {
        return None;
    }
    let mut remaining = artifact.bytes.as_bytes();
    let mut events = vec![];
    while !remaining.is_empty() {
        let header = remaining.get(..4)?;
        let len = u32::from_be_bytes(header.try_into().ok()?) as usize;
        remaining = &remaining[4..];
        // A failed live stream can end midway through its final event frame.
        let Some(payload) = remaining.get(..len) else {
            break;
        };
        remaining = &remaining[len..];
        events.push(payload.to_vec());
    }
    Some(events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_rpc::Assurance;
    use hellas_rpc::protocol::invocation::PreparedInvocation;

    fn input(
        policy: &GrantPolicy,
        body: &[u8],
    ) -> (PreparedInvocation, hellas_auth::ProducerSigningKey) {
        let key = hellas_channel::test_support::principal(2).1;
        let contract = hellas_rpc::FetchContract::http().unwrap();
        let request = match policy.http() {
            Some(resource) => crate::test_support::http_body(resource, body),
            None => hellas_fetch::http::HttpFetchRequest {
                url: "https://open.test/".into(),
                method: "GET".into(),
                headers: vec![],
                body_base64: String::new(),
                tls: Some(hellas_fetch::HttpTls {
                    roots: hellas_fetch::HttpTrustRoots::WebPki,
                    spki_sha256: vec![],
                }),
                max_response_bytes: 4096,
            },
        };
        let events = hellas_rpc::fetch::build_input_events_with_retention(
            "http",
            "fetch",
            &serde_json::to_vec(&request).unwrap(),
            contract.manifest_id(),
            Assurance::ProducerSigned,
            &hellas_channel::test_support::principal(1).1,
            hellas_rpc::Retention::Ephemeral,
        )
        .unwrap();
        let input = hellas_rpc::protocol::invocation::fetch::prepare(
            &events,
            &contract,
            key.public_key(),
            policy.invocation_policy.canonical_bytes().unwrap(),
            [1; 32],
        )
        .unwrap();
        (input, key)
    }

    fn head(status: u16, content_type: &str) -> Vec<u8> {
        hellas_rpc::fetch::encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(
            HttpResponseEvent::Head {
                status,
                headers: vec![
                    ("content-type".into(), content_type.into()),
                    ("content-encoding".into(), "identity".into()),
                ],
            },
        )))
        .unwrap()
    }

    fn body(bytes: &str) -> Vec<u8> {
        hellas_rpc::fetch::encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(
            HttpResponseEvent::Body {
                base64: STANDARD.encode(bytes),
            },
        )))
        .unwrap()
    }

    fn finished(events: &[Vec<u8>]) -> InvocationOutput {
        let terminal = hellas_rpc::fetch::encode_fetch_terminal_payload(&OutputEvent::Finished {
            stop_reason: hellas_rpc::output::StopReason::EndOfText,
            usage: None,
        })
        .unwrap();
        hellas_rpc::protocol::invocation::fetch::output(events, &terminal).unwrap()
    }

    /// A failed result whose authenticated prefix is `events`.
    fn failed(
        input: &PreparedInvocation,
        key: &hellas_auth::ProducerSigningKey,
        events: &[Vec<u8>],
        reason: FailureReason,
    ) -> InvocationOutput {
        use hellas_rpc::protocol::invocation::output::{OutputStream, verify};
        let mut framed = vec![];
        for event in events {
            framed.extend_from_slice(&(event.len() as u32).to_be_bytes());
            framed.extend_from_slice(event);
        }
        let mut stream = OutputStream::new(&input.request, key, 65_536).unwrap();
        if !framed.is_empty() {
            stream
                .push(
                    hellas_rpc::protocol::invocation::fetch::RESPONSE_EVENTS,
                    hellas_rpc::protocol::invocation::fetch::RESPONSE_EVENTS_FORMAT,
                    0,
                    &framed,
                )
                .unwrap();
        }
        let (_, events) = stream.fail(reason).unwrap();
        verify(&input.request, &key.public_key(), &events, 65_536).unwrap()
    }

    fn settle(
        policy: &GrantPolicy,
        input: &PreparedInvocation,
        key: &hellas_auth::ProducerSigningKey,
        output: &InvocationOutput,
    ) -> UsageObservation {
        super::usage(
            policy,
            hellas_rpc::protocol::invocation::CapacityDomain::Fetch,
            input,
            output,
            &key.public_key(),
            crate::work_store::grant::store::resource_charge(policy, input).unwrap(),
        )
    }

    const CHAT: &[u8] = br#"{"model":"fixture","max_tokens":8}"#;

    /// A Messages seller is charged from the vendor bytes it signed: cache
    /// reads as cached input, cache writes on their own meter, the rest of
    /// the input, and the final output.
    #[test]
    fn a_messages_response_is_metered_from_its_signed_stream() {
        let mut policy = crate::test_support::policy();
        let mut resource = crate::test_support::chat_resource("https://anthropic.test", 8);
        let mut operation = hellas_fetch::resource::Operation::profiled(
            "/v1/messages",
            Profile::AnthropicMessagesV1 {
                max_output_tokens: 8,
            },
            4096,
        );
        operation.max_response_bytes = 4096;
        resource.operations = vec![operation];
        crate::test_support::use_http(&mut policy, resource);
        let (input, key) = input(&policy, CHAT);
        let stream = concat!(
            "event: message_start\n",
            r#"data: {"type":"message_start","message":{"usage":{"input_tokens":4,"cache_creation_input_tokens":2,"cache_read_input_tokens":10,"output_tokens":1}}}"#,
            "\n\nevent: content_block_delta\n",
            r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}"#,
            "\n\nevent: message_delta\n",
            r#"data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}"#,
            "\n\nevent: message_stop\n",
            r#"data: {"type":"message_stop"}"#,
            "\n\n",
        );
        let output = finished(&[head(200, "text/event-stream"), body(stream)]);
        assert_eq!(
            settle(&policy, &input, &key, &output),
            UsageObservation::Observed(Charge([1, 4, 7, 0, 0, 10, 2]))
        );
    }

    #[test]
    fn chat_usage_charges_uncached_and_cached_input_apart() {
        let policy = crate::test_support::policy();
        let (input, key) = input(&policy, CHAT);
        let response = r#"{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":3,"total_tokens":13,"prompt_tokens_details":{"cached_tokens":4}}}"#;
        let output = finished(&[head(200, "application/json"), body(response)]);
        assert_eq!(
            settle(&policy, &input, &key, &output),
            UsageObservation::Observed(Charge([1, 6, 3, 0, 0, 4, 0]))
        );
    }

    /// Each classifier payment becomes its grant charge.
    #[test]
    fn the_classifier_decides_the_charge() {
        let policy = crate::test_support::policy();
        let (input, key) = input(&policy, CHAT);
        let request = UsageObservation::Observed(Charge([1, 0, 0, 0, 0, 0, 0]));
        // A rate limit is free and does not count.
        let limited = finished(&[head(429, "application/json"), body("{}")]);
        assert_eq!(
            settle(&policy, &input, &key, &limited),
            UsageObservation::Observed(Charge::default())
        );
        // The buyer's own bad request pays the request fee.
        let refused = finished(&[head(400, "application/json"), body("{}")]);
        assert_eq!(settle(&policy, &input, &key, &refused), request);
        // A capped 200 without usage pays the request fee; a capped 429 is free.
        let capped = failed(
            &input,
            &key,
            &[head(200, "text/event-stream")],
            FailureReason::CallerLimit,
        );
        assert_eq!(settle(&policy, &input, &key, &capped), request);
        let capped = failed(
            &input,
            &key,
            &[head(429, "application/json")],
            FailureReason::CallerLimit,
        );
        assert_eq!(
            settle(&policy, &input, &key, &capped),
            UsageObservation::Observed(Charge::default())
        );
        // An unreachable upstream is free.
        let unreachable = failed(&input, &key, &[], FailureReason::Unavailable);
        assert_eq!(
            settle(&policy, &input, &key, &unreachable),
            UsageObservation::Observed(Charge::default())
        );
        // A metered 2xx without usage is an accounting fault.
        let invalid = finished(&[head(200, "application/json"), body("{}")]);
        assert_eq!(
            settle(&policy, &input, &key, &invalid),
            UsageObservation::Unverified(Charge([1, 0, 0, 0, 0, 0, 0]))
        );
        // A stream cut before its terminal pays the usage reported so far.
        let cut = failed(
            &input,
            &key,
            &[
                head(200, "text/event-stream"),
                body("data: {\"choices\":[]}\n\n"),
            ],
            FailureReason::Execution,
        );
        assert_eq!(settle(&policy, &input, &key, &cut), request);
    }

    /// Generic egress has no profile: a delivered response pays the request
    /// fee whatever its body says.
    #[test]
    fn generic_egress_is_priced_per_request() {
        let mut policy = crate::test_support::policy();
        for entry in &mut policy.invocation_policy.admissions {
            if let hellas_rpc::protocol::invocation::Admission::Fetch { admission } = entry {
                admission.resource = None;
            }
        }
        let (input, key) = input(&policy, b"");
        let output = finished(&[head(200, "application/json"), body(r#"{"usage":{}}"#)]);
        assert_eq!(
            settle(&policy, &input, &key, &output),
            UsageObservation::Observed(Charge([1, 0, 0, 0, 0, 0, 0]))
        );
    }
}
