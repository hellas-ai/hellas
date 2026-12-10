//! Meter only fully verified application usage. Generic invocations cost one request.
use crate::model::grant::{
    budget::{Charge, Meter, UsageObservation},
    records::GrantPolicy,
};
use crate::work_store::grant::store::unverified_charge;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hellas_fetch::dialect::Dialect;
use hellas_fetch::http::HttpResponseEvent;
use hellas_fetch::usage::{Mode, UsageDecoder};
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
    // The upstream refused the request, or failed before producing any
    // response: it did no work, so one request is charged and nothing counts
    // against the grant.
    if matches!(
        output.outcome,
        Outcome::Failed(FailureReason::UpstreamRejected | FailureReason::Unavailable)
    ) {
        return UsageObservation::Observed(charge);
    }
    // Without verified usage a metered generation is charged at least its
    // own size: the vendor may have processed all of it.
    let floor = |otherwise| match unverified(policy, input, reserved) {
        UsageObservation::BackendFault => otherwise,
        charged => charged,
    };
    // A 4xx or 5xx answer did no work; anything else unmetered is unverified.
    let incomplete = |status: Option<u16>| {
        if status.is_some_and(|status| (400..600).contains(&status)) {
            UsageObservation::Observed(charge)
        } else {
            floor(UsageObservation::BackendFault)
        }
    };
    // The provider that enforced the caller's signed cap signs this reason
    // into the authenticated output; it is not a backend failure, but the
    // vendor may already have processed the input.
    if matches!(output.outcome, Outcome::Failed(FailureReason::CallerLimit)) {
        return floor(UsageObservation::Unknown);
    }
    if domain == hellas_rpc::protocol::invocation::CapacityDomain::Gpu {
        return UsageObservation::Observed(charge);
    }
    let Ok(parameters) = hellas_rpc::protocol::invocation::fetch::Parameters::from_canonical_bytes(
        input.input.parameters.as_bytes(),
    ) else {
        return UsageObservation::Unknown;
    };
    if policy.responses.is_none() && policy.http.is_none() {
        return UsageObservation::Observed(charge);
    }
    if parameters.contract.schema() == hellas_rpc::FetchSchema::StatelessResponsesV1 {
        let Ok(response) = hellas_rpc::protocol::invocation::fetch::decode_output(output, provider)
        else {
            return floor(UsageObservation::BackendFault);
        };
        let (_, terminal) = response.output_event_payloads();
        let Ok(hellas_rpc::fetch::FetchTerminalPayload::Finished { usage, .. }) =
            hellas_rpc::fetch::decode_fetch_terminal_payload(terminal)
        else {
            return floor(UsageObservation::BackendFault);
        };
        let Some(hellas_rpc::output::Usage {
            input_tokens: Some(input),
            output_tokens: Some(output),
            total_tokens,
            cached_input_tokens,
        }) = usage
        else {
            return floor(UsageObservation::BackendFault);
        };
        if total_tokens.is_some_and(|total| input.checked_add(output) != Some(total)) {
            return floor(UsageObservation::BackendFault);
        }
        charge_input(&mut charge, input, cached_input_tokens);
        charge.set(Meter::OutputTokens, output);
        return UsageObservation::Observed(charge);
    }
    let Some(resource) = policy.http.as_ref() else {
        return UsageObservation::Unknown;
    };
    if resource.dialect == Dialect::None {
        return UsageObservation::Observed(charge);
    }
    // Admission permits empty GET/HEAD requests on unmodelled health paths
    // without reserving output tokens. Classify the same signed request at
    // settlement so a non-generating response cannot fault the resource.
    let [artifact] = input.input.artifacts.as_slice() else {
        return UsageObservation::Unknown;
    };
    let Ok(signed_events) =
        hellas_rpc::protocol::value::decode_canonical_dag_cbor::<Vec<_>>(artifact.bytes.as_bytes())
    else {
        return UsageObservation::Unknown;
    };
    let Ok(signed) = hellas_rpc::fetch::verify_input_events(&signed_events) else {
        return UsageObservation::Unknown;
    };
    let Ok(request) = hellas_fetch::http::HttpFetchRequest::decode(signed.body.as_bytes()) else {
        return UsageObservation::Unknown;
    };
    if matches!(request.method.as_str(), "GET" | "HEAD")
        && request.body().is_ok_and(|body| body.is_empty())
        && resource.matches(&request).ok() == Some(0)
    {
        return UsageObservation::Observed(charge);
    }
    let Ok(response) = hellas_rpc::protocol::invocation::fetch::decode_output(output, provider)
    else {
        if output.is_success() {
            return floor(UsageObservation::BackendFault);
        }
        // A failed execution still carries its authenticated event prefix.
        // Its head distinguishes an upstream rejection from a corrupt backend;
        // a caller-capped failure already carries its signed reason above.
        let Some(status) = failed_status(output) else {
            return floor(UsageObservation::BackendFault);
        };
        return incomplete(Some(status));
    };
    let (events, _) = response.output_event_payloads();
    let mut decoder = UsageDecoder::new(Mode::Strict(resource.dialect), None, None);
    let mut head = false;
    let mut status = None;
    for event in events {
        match hellas_rpc::fetch::decode_fetch_event_payload(event) {
            Ok(OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Head {
                status: head_status,
                headers,
            }))) => {
                if head {
                    return floor(UsageObservation::BackendFault);
                }
                head = true;
                status = Some(head_status);
                let header = |key: &str| -> Option<Option<&str>> {
                    let mut values = headers
                        .iter()
                        .filter(|(name, _)| name.eq_ignore_ascii_case(key))
                        .map(|(_, v)| v.as_str());
                    let value = values.next();
                    values.next().is_none().then_some(value)
                };
                let Some(content_type) = header("content-type") else {
                    return incomplete(status);
                };
                let Some(content_encoding) = header("content-encoding") else {
                    return incomplete(status);
                };
                decoder.content(content_type, content_encoding);
            }
            Ok(OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Body { base64 }))) => {
                if !head {
                    return floor(UsageObservation::BackendFault);
                }
                let Ok(bytes) = STANDARD.decode(base64) else {
                    return floor(UsageObservation::BackendFault);
                };
                decoder.push(&bytes);
            }
            _ => return floor(UsageObservation::BackendFault),
        }
    }
    decoder.finish();
    let Ok(usage) = decoder.strict_usage() else {
        return incomplete(status);
    };
    charge_input(&mut charge, usage.input, usage.cached);
    charge.set(Meter::CacheWriteTokens, usage.cache_write.unwrap_or(0));
    charge.set(Meter::OutputTokens, usage.output);
    UsageObservation::Observed(charge)
}
/// The vendor's input count includes what it served from its prompt cache,
/// reported as a detail. Cached input is charged on its own meter and the
/// rest as input; a missing detail, or one larger than the input, charges
/// all of it as uncached input.
fn charge_input(charge: &mut Charge, input: u64, cached: Option<u64>) {
    let cached = cached.filter(|cached| *cached <= input).unwrap_or(0);
    charge.set(Meter::InputTokens, input - cached);
    charge.set(Meter::CachedInputTokens, cached);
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
/// The status carried by a failed execution's authenticated response-event
/// prefix, if it is structurally readable.
fn failed_status(output: &InvocationOutput) -> Option<u16> {
    let [artifact] = output.artifacts.as_slice() else {
        return None;
    };
    if artifact.name != hellas_rpc::protocol::invocation::fetch::RESPONSE_EVENTS
        || artifact.format != hellas_rpc::protocol::invocation::fetch::RESPONSE_EVENTS_FORMAT
    {
        return None;
    }
    let mut remaining = artifact.bytes.as_bytes();
    let mut status = None;
    while !remaining.is_empty() {
        let header = remaining.get(..4)?;
        let len = u32::from_be_bytes(header.try_into().ok()?) as usize;
        remaining = &remaining[4..];
        // A failed live stream can end midway through its final event frame.
        let Some(payload) = remaining.get(..len) else {
            break;
        };
        remaining = &remaining[len..];
        match hellas_rpc::fetch::decode_fetch_event_payload(payload).ok()? {
            OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Head {
                status: head_status,
                ..
            })) if status.is_none() => status = Some(head_status),
            OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Body { .. }))
                if status.is_some() => {}
            _ => return None,
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::grant::budget::Usage;
    use hellas_fetch::http::HttpFetchRequest;
    use hellas_rpc::Assurance;

    fn transcript(usage: Option<hellas_rpc::output::Usage>) -> InvocationOutput {
        let terminal = hellas_rpc::fetch::encode_fetch_terminal_payload(&OutputEvent::Finished {
            stop_reason: hellas_rpc::output::StopReason::EndOfText,
            usage,
        })
        .unwrap();
        hellas_rpc::protocol::invocation::fetch::output(&[], &terminal).unwrap()
    }
    fn observed(policy: &GrantPolicy, body: &[u8], output: &InvocationOutput) -> UsageObservation {
        let key = hellas_channel::test_support::principal(1).1;
        let contract = hellas_channel::test_support::test_responses_contract();
        let events = hellas_rpc::fetch::build_input_events_with_retention(
            "openai",
            "responses",
            body,
            contract.manifest_id(),
            Assurance::ProducerSigned,
            &key,
            hellas_rpc::Retention::Ephemeral,
        )
        .unwrap();
        let provider = hellas_channel::test_support::principal(2).1.public_key();
        let input = hellas_rpc::protocol::invocation::fetch::prepare(
            &events,
            &contract,
            provider,
            policy.invocation_policy.canonical_bytes().unwrap(),
            [1; 32],
        )
        .unwrap();
        super::usage(
            policy,
            hellas_rpc::protocol::invocation::CapacityDomain::Fetch,
            &input,
            output,
            &provider,
            crate::work_store::grant::store::resource_charge(policy, &input).unwrap(),
        )
    }

    /// A recipient cannot make the vendor process a large input and then have
    /// the job fail for one input token.
    #[test]
    fn a_failed_generation_is_charged_at_least_its_own_size() {
        let policy = crate::test_support::policy();
        let body = serde_json::to_vec(&serde_json::json!({
            "model": "fixture",
            "input": "x".repeat(50_000),
            "max_output_tokens": 8,
        }))
        .unwrap();
        let failed = |reason| InvocationOutput {
            outcome: Outcome::Failed(reason),
            artifacts: vec![],
            metadata: hellas_rpc::JsonBytes(vec![]),
        };
        for reason in [
            FailureReason::OutputLimit,
            FailureReason::CallerLimit,
            FailureReason::Execution,
            FailureReason::ExecutionTimeout,
            FailureReason::Cancelled,
        ] {
            assert_eq!(
                observed(&policy, &body, &failed(reason)),
                UsageObservation::Unverified(Charge([1, body.len() as u64, 8, 0, 0, 0, 0])),
                "{reason:?}"
            );
        }
        // The vendor refused the request, or failed before any response: no
        // work, one request, and nothing counts against the grant.
        for reason in [FailureReason::UpstreamRejected, FailureReason::Unavailable] {
            assert_eq!(
                observed(&policy, &body, &failed(reason)),
                UsageObservation::Observed(Charge([1, 0, 0, 0, 0, 0, 0])),
                "{reason:?}"
            );
        }
        // A metered HTTP request cannot pick a response cap that cuts usage off.
        let http = http_policy();
        let (input, _) = http_input(&http);
        let artifact = &input.input.artifacts[0];
        let events: Vec<hellas_rpc::InputEventEnvelope> =
            hellas_rpc::protocol::value::decode_canonical_dag_cbor(artifact.bytes.as_bytes())
                .unwrap();
        let signed = hellas_rpc::fetch::verify_input_events(&events).unwrap();
        let mut request = HttpFetchRequest::decode(signed.body.as_bytes()).unwrap();
        request.max_response_bytes = 1;
        assert_eq!(
            http.http.as_ref().unwrap().matches(&request),
            Err(hellas_fetch::template::TemplateError::ResponseCap)
        );
    }

    fn metered(policy: &GrantPolicy, output: &InvocationOutput) -> Usage {
        let key = hellas_channel::test_support::principal(1).1;
        let contract = hellas_channel::test_support::test_responses_contract();
        let events = hellas_rpc::fetch::build_input_events_with_retention(
            "openai",
            "responses",
            b"{}",
            contract.manifest_id(),
            Assurance::ProducerSigned,
            &key,
            hellas_rpc::Retention::Ephemeral,
        )
        .unwrap();
        let provider = hellas_channel::test_support::principal(2).1.public_key();
        let input = hellas_rpc::protocol::invocation::fetch::prepare(
            &events,
            &contract,
            provider,
            policy.invocation_policy.canonical_bytes().unwrap(),
            [1; 32],
        )
        .unwrap();
        super::usage(
            policy,
            hellas_rpc::protocol::invocation::CapacityDomain::Fetch,
            &input,
            output,
            &provider,
            Charge::default(),
        )
        .journal_fields()
        .0
        .map_or(Usage::Unknown, Usage::Observed)
    }

    /// The vendor's input count includes its cached input; a missing cached
    /// detail, or one above the input, charges all input as uncached.
    #[test]
    fn responses_meter_uncached_and_cached_input_apart() {
        let policy = crate::test_support::policy();
        // Reported input, cached detail and output; charged input and cached input.
        for (input, cached, output, charged, charged_cached) in [
            // A one-question web search, 4,352 of its 12,807 input tokens cached.
            (12_807, Some(4_352), 150, 8_455, 4_352),
            (12_807, None, 150, 12_807, 0),
            (3, Some(4), 2, 3, 0),
            (0, Some(0), 0, 0, 0),
            (u64::MAX, Some(u64::MAX), 0, 0, u64::MAX),
        ] {
            let events = transcript(Some(hellas_rpc::output::Usage {
                input_tokens: Some(input),
                output_tokens: Some(output),
                total_tokens: input.checked_add(output),
                cached_input_tokens: cached,
            }));
            assert_eq!(
                metered(&policy, &events),
                Usage::Observed(Charge([1, charged, output, 0, 0, charged_cached, 0]))
            );
        }
        assert_eq!(
            metered(
                &policy,
                &InvocationOutput {
                    outcome: hellas_rpc::protocol::invocation::output::Outcome::Succeeded,
                    artifacts: vec![],
                    metadata: hellas_rpc::JsonBytes(vec![])
                }
            ),
            Usage::Unknown
        );
    }

    fn http_input(
        policy: &GrantPolicy,
    ) -> (
        hellas_rpc::protocol::invocation::PreparedInvocation,
        hellas_auth::ProducerSigningKey,
    ) {
        http_request(policy, "https://glm.test/v1/chat/completions")
    }

    fn http_request(
        policy: &GrantPolicy,
        url: &str,
    ) -> (
        hellas_rpc::protocol::invocation::PreparedInvocation,
        hellas_auth::ProducerSigningKey,
    ) {
        let key = hellas_channel::test_support::principal(2).1;
        let contract = hellas_rpc::FetchContract::http().unwrap();
        let request = HttpFetchRequest {
            url: url.into(),
            method: "POST".into(),
            headers: vec![],
            body_base64: STANDARD.encode(br#"{"max_tokens":8}"#),
            tls: Some(hellas_fetch::HttpTls {
                roots: hellas_fetch::HttpTrustRoots::WebPki,
                spki_sha256: vec![],
            }),
            max_response_bytes: 4096,
        };
        let events = hellas_rpc::fetch::build_input_events_with_retention(
            "openai",
            "responses",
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

    /// Sign a failed HTTP result whose authenticated prefix is the response
    /// head and no body bytes, as the provider produces at a signed cap.
    fn http_failure(
        input: &hellas_rpc::protocol::invocation::PreparedInvocation,
        key: &hellas_auth::ProducerSigningKey,
        reason: FailureReason,
    ) -> InvocationOutput {
        use hellas_rpc::protocol::invocation::output::{OutputStream, verify};
        let head = hellas_rpc::fetch::encode_fetch_event_payload(&OutputEvent::Adaptor(
            AdaptorEvent::Http(HttpResponseEvent::Head {
                status: 200,
                headers: vec![
                    ("content-type".into(), "text/event-stream".into()),
                    ("content-encoding".into(), "identity".into()),
                ],
            }),
        ))
        .unwrap();
        let mut framed = (head.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&head);
        let mut stream = OutputStream::new(&input.request, key, 65_536).unwrap();
        stream
            .push(
                hellas_rpc::protocol::invocation::fetch::RESPONSE_EVENTS,
                hellas_rpc::protocol::invocation::fetch::RESPONSE_EVENTS_FORMAT,
                0,
                &framed,
            )
            .unwrap();
        let (_, events) = stream.fail(reason).unwrap();
        verify(&input.request, &key.public_key(), &events, 65_536).unwrap()
    }

    fn http_observation(
        policy: &GrantPolicy,
        input: &hellas_rpc::protocol::invocation::PreparedInvocation,
        key: &hellas_auth::ProducerSigningKey,
        reason: FailureReason,
    ) -> UsageObservation {
        let output = http_failure(input, key, reason);
        super::usage(
            policy,
            hellas_rpc::protocol::invocation::CapacityDomain::Fetch,
            input,
            &output,
            &key.public_key(),
            crate::work_store::grant::store::resource_charge(policy, input).unwrap(),
        )
    }

    fn http_policy() -> GrantPolicy {
        let mut policy = crate::test_support::policy();
        crate::test_support::use_http(
            &mut policy,
            crate::test_support::chat_resource("https://glm.test", 8),
        );
        policy
    }

    /// A Messages seller is charged from the vendor bytes it signed: cache
    /// reads as cached input, cache writes on their own meter, the rest of
    /// the input, and the final output.
    #[test]
    fn a_messages_response_is_metered_from_its_signed_stream() {
        let mut policy = crate::test_support::policy();
        let mut resource = crate::test_support::chat_resource("https://anthropic.test", 8);
        resource.paths = vec!["/v1/messages".into()];
        resource.dialect = hellas_fetch::dialect::Dialect::AnthropicMessages;
        crate::test_support::use_http(&mut policy, resource);
        let (input, key) = http_request(&policy, "https://anthropic.test/v1/messages");
        let event =
            |event: OutputEvent| hellas_rpc::fetch::encode_fetch_event_payload(&event).unwrap();
        let body = concat!(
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
        let terminal = hellas_rpc::fetch::encode_fetch_terminal_payload(&OutputEvent::Finished {
            stop_reason: hellas_rpc::output::StopReason::EndOfText,
            usage: None,
        })
        .unwrap();
        let output = hellas_rpc::protocol::invocation::fetch::output(
            &[
                event(OutputEvent::Adaptor(AdaptorEvent::Http(
                    HttpResponseEvent::Head {
                        status: 200,
                        headers: vec![
                            ("content-type".into(), "text/event-stream".into()),
                            ("content-encoding".into(), "identity".into()),
                        ],
                    },
                ))),
                event(OutputEvent::Adaptor(AdaptorEvent::Http(
                    HttpResponseEvent::Body {
                        base64: STANDARD.encode(body),
                    },
                ))),
            ],
            &terminal,
        )
        .unwrap();
        assert_eq!(
            super::usage(
                &policy,
                hellas_rpc::protocol::invocation::CapacityDomain::Fetch,
                &input,
                &output,
                &key.public_key(),
                crate::work_store::grant::store::resource_charge(&policy, &input).unwrap(),
            ),
            UsageObservation::Observed(Charge([1, 4, 7, 0, 0, 10, 2]))
        );
    }

    #[test]
    fn a_signed_caller_limit_is_charged_at_least_the_request_size() {
        let policy = http_policy();
        let (input, key) = http_input(&policy);
        let observation = http_observation(&policy, &input, &key, FailureReason::CallerLimit);
        assert_eq!(
            observation,
            UsageObservation::Unverified(Charge([1, 16, 8, 0, 0, 0, 0]))
        );
    }

    #[test]
    fn the_same_prefix_with_an_execution_failure_is_unverified() {
        let policy = http_policy();
        let (input, key) = http_input(&policy);
        let observation = http_observation(&policy, &input, &key, FailureReason::Execution);
        assert_eq!(
            observation,
            UsageObservation::Unverified(Charge([1, 16, 8, 0, 0, 0, 0]))
        );
    }

    #[test]
    fn missing_counts_or_contradictory_totals_never_turn_into_a_zero_charge() {
        let policy = crate::test_support::policy();
        for observed in [
            None,
            Some(hellas_rpc::output::Usage {
                input_tokens: None,
                output_tokens: Some(2),
                total_tokens: None,
                cached_input_tokens: None,
            }),
            Some(hellas_rpc::output::Usage {
                input_tokens: Some(3),
                output_tokens: None,
                total_tokens: Some(3),
                cached_input_tokens: None,
            }),
            Some(hellas_rpc::output::Usage {
                input_tokens: Some(3),
                output_tokens: Some(2),
                total_tokens: Some(4),
                cached_input_tokens: None,
            }),
            Some(hellas_rpc::output::Usage {
                input_tokens: None,
                output_tokens: Some(2),
                total_tokens: Some(1),
                cached_input_tokens: None,
            }),
            Some(hellas_rpc::output::Usage {
                input_tokens: Some(u64::MAX),
                output_tokens: Some(2),
                total_tokens: Some(1),
                cached_input_tokens: None,
            }),
        ] {
            assert_eq!(metered(&policy, &transcript(observed)), Usage::Unknown);
        }
    }
}
