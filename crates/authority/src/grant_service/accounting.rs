//! A grant settles a Fetch exchange through the outcome classifier: its
//! payment is the charge, and a request that does not count against quota is
//! charged nothing. Compute costs one request.
use crate::model::grant::{
    budget::{Charge, Meter, UsageObservation},
    records::GrantPolicy,
};
#[cfg(test)]
use base64::{Engine as _, engine::general_purpose::STANDARD};
#[cfg(test)]
use hellas_fetch::http::HttpResponseEvent;
#[cfg(test)]
use hellas_fetch::profile::Profile;
use hellas_fetch::usage::ExchangeReader;
#[cfg(test)]
use hellas_rpc::output::{AdaptorEvent, OutputEvent};
use hellas_rpc::protocol::invocation::AdmissionFacts;
#[cfg(test)]
use hellas_rpc::protocol::invocation::output::FailureReason;
use hellas_rpc::protocol::invocation::output::InvocationOutput;

/// `reserved` is what admission reserved for the job.
pub(crate) fn usage(
    policy: &GrantPolicy,
    facts: AdmissionFacts,
    output: &InvocationOutput,
    reserved: Charge,
) -> UsageObservation {
    let mut charge = Charge::default();
    charge.set(Meter::Requests, 1);
    if facts.capacity_domain == hellas_rpc::protocol::invocation::CapacityDomain::Gpu {
        return UsageObservation::Observed(charge);
    }
    let Some(selection) = facts.fetch() else {
        return UsageObservation::BackendFault;
    };
    let Ok((admission, operation)) = selection.resolve(&policy.invocation_policy) else {
        return UsageObservation::BackendFault;
    };
    let Some(version) = hellas_fetch::HttpAdaptorVersion::parse(admission.contract.adaptor())
    else {
        return UsageObservation::BackendFault;
    };
    use hellas_rpc::protocol::invocation::fetch::{ending, http_events};
    http_events(output)
        .ok()
        .and_then(|events| {
            ExchangeReader::verified_for(
                version,
                operation.and_then(|op| op.profile.as_ref()),
                operation.is_some_and(|op| !op.replace.is_empty()),
                events,
                ending(output),
            )
        })
        .map_or_else(
            || unverified(facts, reserved),
            |exchange| UsageObservation::Fetch(exchange.outcome),
        )
}

pub(super) fn unverified(facts: AdmissionFacts, reserved: Charge) -> UsageObservation {
    facts
        .fetch()
        .and_then(|s| s.metered())
        .map_or(UsageObservation::BackendFault, |(_, size)| {
            UsageObservation::Unverified(crate::work_store::grant::store::charge_for_request_size(
                reserved, size,
            ))
        })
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
            if policy.http().is_some() {
                hellas_rpc::fetch::FetchTarget::Resource {
                    resource: policy.resource,
                    operation: 0,
                }
            } else {
                hellas_rpc::fetch::FetchTarget::Generic
            },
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
                dropped_non_ascii: false,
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
        let terminal =
            hellas_rpc::fetch::encode_http_terminal(hellas_rpc::output::HttpFraming::Length)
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
        _key: &hellas_auth::ProducerSigningKey,
        output: &InvocationOutput,
    ) -> UsageObservation {
        let facts = policy
            .invocation_policy
            .admit(
                input,
                &hellas_channel::test_support::principal(1).1.public_key(),
            )
            .unwrap();
        let result = super::usage(
            policy,
            facts,
            output,
            crate::work_store::grant::store::resource_charge(facts.fetch()),
        );
        let (charge, fault) = result.journal_fields();
        assert!(matches!(result, UsageObservation::Fetch(_)));
        UsageObservation::for_test(
            charge.map_or(
                crate::model::grant::budget::Usage::Unknown,
                crate::model::grant::budget::Usage::Observed,
            ),
            fault,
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
            UsageObservation::Unverified(Charge::default())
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
        assert_eq!(
            settle(&policy, &input, &key, &cut),
            UsageObservation::Observed(Charge::default())
        );
    }

    /// A gzip 400 is never decoded, so a credit refusal in it cannot be told
    /// from the buyer's own error: it is free, as the identity one is.
    #[test]
    fn a_compressed_credit_refusal_is_free() {
        use std::io::Write as _;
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
        let refusal = br#"{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."}}"#;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(refusal).unwrap();
        for (encoding, bytes) in [
            ("identity", refusal.to_vec()),
            ("gzip", gzip.finish().unwrap()),
        ] {
            let head = hellas_rpc::fetch::encode_fetch_event_payload(&OutputEvent::Adaptor(
                AdaptorEvent::Http(HttpResponseEvent::Head {
                    dropped_non_ascii: false,
                    status: 400,
                    headers: vec![
                        ("content-type".into(), "application/json".into()),
                        ("content-encoding".into(), encoding.into()),
                    ],
                }),
            ))
            .unwrap();
            let body = hellas_rpc::fetch::encode_fetch_event_payload(&OutputEvent::Adaptor(
                AdaptorEvent::Http(HttpResponseEvent::Body {
                    base64: STANDARD.encode(&bytes),
                }),
            ))
            .unwrap();
            assert_eq!(
                settle(&policy, &input, &key, &finished(&[head, body])),
                UsageObservation::Observed(Charge::default()),
                "{encoding}"
            );
        }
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
