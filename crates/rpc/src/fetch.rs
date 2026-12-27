use std::str;

use crate::pb::execute::InputEventEnvelope as PbInputEventEnvelope;
use crate::{
    Assurance, CanonicalizationId, ContentId, InputCommitment, InputEventEnvelope,
    InputTranscriptBuilder, JsonBytes, Operation, Retention, StreamVerifyError, scheme_id,
    verify_input_event_envelopes,
};
use hellas_auth::{ProducerSigningKey, PublicKey};
use hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES;
use k256::elliptic_curve::Generate as _;

const INPUT_CANONICALIZATION: &[u8] = b"hellas.fetch.input.v4";
const INPUT_EVENT_KINDS: [&str; 9] = [
    "assurance",
    "execution.environment",
    "request.nonce",
    "service",
    "method",
    "request.retain",
    "request.body",
    "request.target",
    "input.end",
];

pub use crate::protocol::invocation::fetch::{
    MAX_FETCH_OUTPUT_EVENTS, MAX_FETCH_OUTPUT_PAYLOAD_BYTES,
};

/// Raw upstream bytes one streamed output event may cost a built-in driver:
/// the vendor's frame for the event (about 200 bytes for a one-token delta)
/// and its share of the done items and terminal that repeat the output.
const UPSTREAM_BYTES_PER_EVENT: usize = 512;

/// Maximum raw bytes a built-in Fetch driver reads for one streamed
/// response: enough for the largest event count. It is part of the driver
/// contract, so changing it needs a new driver identity.
pub const MAX_FETCH_STREAM_BYTES: usize = MAX_FETCH_OUTPUT_EVENTS * UPSTREAM_BYTES_PER_EVENT;

/// What a prepared Fetch invocation adds to its body: signatures, route,
/// manifest, contract and the canonical invocation policy.
const PREPARED_INPUT_OVERHEAD_BYTES: u32 = 64 * 1024;

/// The encoded prepared invocation for a signed body of `body_bytes`: the
/// input envelope encodes the body as CBOR integers, up to two bytes per octet.
pub const fn prepared_input_bytes(body_bytes: u32) -> u32 {
    2 * body_bytes + PREPARED_INPUT_OVERHEAD_BYTES
}

/// Maximum UTF-8 bytes in each signed Fetch route component (`service` and
/// `method`).
pub use crate::protocol::fetch_contract::MAX_FETCH_ROUTE_COMPONENT_BYTES;

/// The product the buyer authorizes at this destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FetchTarget {
    Generic,
    Resource {
        #[serde(with = "crate::protocol::invocation::fetch::resource_id")]
        resource: hellas_auth::authority::ResourceId,
        operation: usize,
    },
}

impl FetchTarget {
    fn payload(self) -> Result<Vec<u8>, FetchProtocolError> {
        match self {
            Self::Generic => Ok(vec![0]),
            Self::Resource {
                resource,
                operation,
            } if operation < hellas_fetch::resource::MAX_OPERATIONS => {
                let mut bytes = vec![1, operation as u8];
                bytes.extend_from_slice(resource.0.as_bytes());
                Ok(bytes)
            }
            _ => Err(FetchProtocolError::InvalidTarget),
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, FetchProtocolError> {
        match bytes {
            [0] => Ok(Self::Generic),
            [1, operation, id @ ..]
                if usize::from(*operation) < hellas_fetch::resource::MAX_OPERATIONS =>
            {
                let digest = id
                    .try_into()
                    .map_err(|_| FetchProtocolError::InvalidTarget)?;
                Ok(Self::Resource {
                    resource: hellas_auth::authority::ResourceId(hellas_auth::Digest::from_bytes(
                        digest,
                    )),
                    operation: usize::from(*operation),
                })
            }
            _ => Err(FetchProtocolError::InvalidTarget),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchInput {
    pub target: FetchTarget,
    pub input_commitment: InputCommitment,
    pub assurance: Assurance,
    pub caller_key: PublicKey,
    pub execution_environment: ContentId,
    pub service: String,
    pub method: String,
    pub body: JsonBytes,
    pub retention: Retention,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchOutput {
    pub producer_key: PublicKey,
    event_payloads: Vec<Vec<u8>>,
    terminal_payload: Vec<u8>,
}

impl FetchOutput {
    pub(crate) fn from_authenticated_payloads(
        producer_key: PublicKey,
        event_payloads: Vec<Vec<u8>>,
        terminal_payload: Vec<u8>,
    ) -> Self {
        Self {
            producer_key,
            event_payloads,
            terminal_payload,
        }
    }

    pub fn output_event_payloads(&self) -> (&[Vec<u8>], &[u8]) {
        (&self.event_payloads, &self.terminal_payload)
    }
}

pub fn input_canonicalization() -> CanonicalizationId {
    CanonicalizationId::from_bytes(INPUT_CANONICALIZATION)
}

pub fn build_input_events(
    target: FetchTarget,
    service: &str,
    method: &str,
    payload: &[u8],
    execution_environment: ContentId,
    assurance: Assurance,
    key: &ProducerSigningKey,
) -> Result<Vec<InputEventEnvelope>, FetchProtocolError> {
    build_input_events_with_retention(
        target,
        service,
        method,
        payload,
        execution_environment,
        assurance,
        key,
        Retention::Retain,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_input_events_with_retention(
    target: FetchTarget,
    service: &str,
    method: &str,
    payload: &[u8],
    execution_environment: ContentId,
    assurance: Assurance,
    key: &ProducerSigningKey,
    retention: Retention,
) -> Result<Vec<InputEventEnvelope>, FetchProtocolError> {
    build_input_events_with_nonce(
        target,
        service,
        method,
        payload,
        execution_environment,
        assurance,
        key,
        retention,
        <[u8; 32]>::generate(),
    )
}

/// A caller-retained nonce lets an interrupted purchase reconstruct its exact
/// signed input without retaining the Fetch body in a journal.
#[allow(clippy::too_many_arguments)]
pub fn build_input_events_with_nonce(
    target: FetchTarget,
    service: &str,
    method: &str,
    payload: &[u8],
    execution_environment: ContentId,
    assurance: Assurance,
    key: &ProducerSigningKey,
    retention: Retention,
    nonce: [u8; 32],
) -> Result<Vec<InputEventEnvelope>, FetchProtocolError> {
    validate_service_method(service.as_bytes(), method.as_bytes())?;
    validate_request_body_limit(payload)?;
    validate_json("request.body", payload)?;
    let mut builder = InputTranscriptBuilder::new(
        scheme_id(Operation::Fetch, assurance),
        key,
        input_canonicalization(),
    );
    builder.push("assurance", vec![assurance.to_byte()])?;
    builder.push(
        "execution.environment",
        execution_environment.as_bytes().to_vec(),
    )?;
    builder.push("request.nonce", nonce.to_vec())?;
    builder.push("service", service.as_bytes().to_vec())?;
    builder.push("method", method.as_bytes().to_vec())?;
    builder.push("request.retain", vec![u8::from(retention.should_retain())])?;
    builder.push("request.body", payload.to_vec())?;
    builder.push("request.target", target.payload()?)?;
    builder.push("input.end", Vec::new())?;
    let (events, _) = builder.finish()?;
    Ok(events)
}

pub fn verify_input_events(
    events: &[InputEventEnvelope],
) -> Result<FetchInput, FetchProtocolError> {
    // Shape and byte bounds are deliberately checked before signature
    // verification. The Fetch input language has exactly nine events, so an
    // adversarial peer must never be able to buy an unbounded signature loop
    // by appending otherwise well-formed envelopes.
    let parts = input_parts(events)?;
    let caller_key = *events[0].event().public_key();
    let assurance = parts.assurance;
    let input_commitment =
        verify_input_event_envelopes(scheme_id(Operation::Fetch, assurance), &caller_key, events)?;
    validate_json("request.body", parts.body)?;
    Ok(FetchInput {
        target: parts.target,
        input_commitment,
        assurance,
        caller_key,
        execution_environment: parts.execution_environment,
        service: parts.service.to_string(),
        method: parts.method.to_string(),
        body: JsonBytes::new(parts.body.to_vec()),
        retention: parts.retention,
    })
}

/// Rejects oversized or invalid fixed Fetch payload shapes directly on the
/// decoded protobuf request, before envelope conversion hashes payloads or
/// allocates the signed domain objects.
pub fn validate_input_event_pb_shape(
    events: &[PbInputEventEnvelope],
) -> Result<(), FetchProtocolError> {
    input_payload_parts(events)?;
    for (index, (event, expected)) in events.iter().zip(INPUT_EVENT_KINDS).enumerate() {
        let Some(body) = &event.body else {
            // Domain conversion reports the more precise missing-body error.
            continue;
        };
        if body.kind != expected {
            return Err(FetchProtocolError::UnexpectedInputEvent {
                index,
                expected,
                actual: bounded_kind(&body.kind),
            });
        }
        if body.canonicalization_id != input_canonicalization().as_bytes() {
            return Err(FetchProtocolError::InputCanonicalizationMismatch { index });
        }
    }
    Ok(())
}

struct FetchInputParts<'a> {
    target: FetchTarget,
    assurance: Assurance,
    execution_environment: ContentId,
    service: &'a str,
    method: &'a str,
    body: &'a [u8],
    retention: Retention,
}

trait FetchInputPayload {
    fn fetch_payload(&self) -> &[u8];
}

impl FetchInputPayload for InputEventEnvelope {
    fn fetch_payload(&self) -> &[u8] {
        self.payload()
    }
}

impl FetchInputPayload for PbInputEventEnvelope {
    fn fetch_payload(&self) -> &[u8] {
        &self.payload
    }
}

fn input_parts(events: &[InputEventEnvelope]) -> Result<FetchInputParts<'_>, FetchProtocolError> {
    if events.len() != INPUT_EVENT_KINDS.len() {
        return Err(FetchProtocolError::WrongInputEventCount {
            actual: events.len(),
        });
    }
    for (index, (event, expected)) in events.iter().zip(INPUT_EVENT_KINDS).enumerate() {
        expect_input_event(event, index, expected)?;
    }
    input_payload_parts(events)
}

fn input_payload_parts<T: FetchInputPayload>(
    events: &[T],
) -> Result<FetchInputParts<'_>, FetchProtocolError> {
    if events.len() != INPUT_EVENT_KINDS.len() {
        return Err(FetchProtocolError::WrongInputEventCount {
            actual: events.len(),
        });
    }
    let payload = |index: usize| events[index].fetch_payload();
    if !payload(8).is_empty() {
        return Err(FetchProtocolError::NonEmptyInputEnd);
    }
    let execution_environment =
        ContentId::from_slice(payload(1)).map_err(|_| FetchProtocolError::WrongInputLength {
            field: "execution.environment",
            actual: payload(1).len(),
        })?;
    if payload(2).len() != 32 {
        return Err(FetchProtocolError::WrongInputLength {
            field: "request.nonce",
            actual: payload(2).len(),
        });
    }
    validate_service_method(payload(3), payload(4))?;
    let service = str::from_utf8(payload(3)).map_err(|source| FetchProtocolError::Utf8 {
        field: "service",
        source,
    })?;
    let method = str::from_utf8(payload(4)).map_err(|source| FetchProtocolError::Utf8 {
        field: "method",
        source,
    })?;
    let [retention] = payload(5) else {
        return Err(FetchProtocolError::WrongInputLength {
            field: "request.retain",
            actual: payload(5).len(),
        });
    };
    let retention = match retention {
        0 => Retention::Ephemeral,
        1 => Retention::Retain,
        tag => {
            return Err(FetchProtocolError::InvalidRetention { actual: vec![*tag] });
        }
    };
    let [assurance] = payload(0) else {
        return Err(FetchProtocolError::WrongAssuranceLength {
            actual: payload(0).len(),
        });
    };
    let assurance = Assurance::from_byte(*assurance)
        .map_err(|_| FetchProtocolError::UnknownAssurance(*assurance))?;
    validate_request_body_limit(payload(6))?;
    Ok(FetchInputParts {
        target: FetchTarget::decode(payload(7))?,
        assurance,
        execution_environment,
        service,
        method,
        body: payload(6),
        retention,
    })
}

fn validate_service_method(service: &[u8], method: &[u8]) -> Result<(), FetchProtocolError> {
    if service.is_empty() {
        return Err(FetchProtocolError::EmptyService);
    }
    if method.is_empty() {
        return Err(FetchProtocolError::EmptyMethod);
    }
    if service.len() > MAX_FETCH_ROUTE_COMPONENT_BYTES {
        return Err(FetchProtocolError::RouteComponentLimit {
            field: "service",
            actual: service.len(),
        });
    }
    if method.len() > MAX_FETCH_ROUTE_COMPONENT_BYTES {
        return Err(FetchProtocolError::RouteComponentLimit {
            field: "method",
            actual: method.len(),
        });
    }
    Ok(())
}

fn validate_json(field: &'static str, bytes: &[u8]) -> Result<(), FetchProtocolError> {
    hellas_fetch::json::valid_json(bytes)
        .map_err(|source| FetchProtocolError::Json { field, source })
}

fn expect_input_event(
    event: &InputEventEnvelope,
    index: usize,
    expected: &'static str,
) -> Result<(), FetchProtocolError> {
    if event.event().body().kind() == expected {
        if event.event().body().canonicalization() == input_canonicalization() {
            Ok(())
        } else {
            Err(FetchProtocolError::InputCanonicalizationMismatch { index })
        }
    } else {
        Err(FetchProtocolError::UnexpectedInputEvent {
            index,
            expected,
            actual: bounded_kind(event.event().body().kind()),
        })
    }
}

fn bounded_kind(kind: &str) -> String {
    const MAX_DISPLAY_BYTES: usize = 64;
    if kind.len() <= MAX_DISPLAY_BYTES {
        kind.to_string()
    } else {
        format!("<{} UTF-8 bytes>", kind.len())
    }
}

fn validate_request_body_limit(payload: &[u8]) -> Result<(), FetchProtocolError> {
    if payload.len() > MAX_FETCH_REQUEST_BODY_BYTES {
        Err(FetchProtocolError::RequestBodyLimit {
            actual: payload.len(),
        })
    } else {
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FetchProtocolError {
    #[error("invalid signed Fetch target")]
    InvalidTarget,
    #[error("fetch service must not be empty")]
    EmptyService,
    #[error("fetch method must not be empty")]
    EmptyMethod,
    #[error(
        "fetch {field} contains {actual} bytes, over the {MAX_FETCH_ROUTE_COMPONENT_BYTES}-byte limit"
    )]
    RouteComponentLimit { field: &'static str, actual: usize },
    #[error("fetch input transcript must contain exactly 9 events, got {actual}")]
    WrongInputEventCount { actual: usize },
    #[error("fetch assurance must be exactly one byte, got {actual}")]
    WrongAssuranceLength { actual: usize },
    #[error("unknown fetch assurance tag 0x{0:02x}")]
    UnknownAssurance(u8),
    #[error("fetch retention signal must be exactly one byte, 0 or 1; got {actual:?}")]
    InvalidRetention { actual: Vec<u8> },
    #[error("fetch {field} must be 32 bytes, got {actual}")]
    WrongInputLength { field: &'static str, actual: usize },
    #[error(
        "fetch request body contains {actual} bytes, over the {MAX_FETCH_REQUEST_BODY_BYTES}-byte limit"
    )]
    RequestBodyLimit { actual: usize },
    #[error("fetch input event {index} must be {expected}, got {actual}")]
    UnexpectedInputEvent {
        index: usize,
        expected: &'static str,
        actual: String,
    },
    #[error("fetch input event {index} must use the fetch input canonicalization")]
    InputCanonicalizationMismatch { index: usize },
    #[error("fetch input.end payload must be empty")]
    NonEmptyInputEnd,
    #[error("fetch {field} event is not UTF-8: {source}")]
    Utf8 {
        field: &'static str,
        #[source]
        source: str::Utf8Error,
    },
    #[error("fetch {field} must be UTF-8 JSON: {source}")]
    Json {
        field: &'static str,
        #[source]
        source: hellas_fetch::json::JsonError,
    },
    #[error("fetch stream verification failed: {0}")]
    Stream(#[from] StreamVerifyError),
}

#[cfg(test)]
mod tests;

// ---------------------------------------------------------------------
// Payload semantics: the dag-cbor event language inside signed fetch
// output transcripts. `FetchOutput` above holds authenticated raw payload
// bytes; these codecs give those bytes their
// meaning. The codec strings version the payload shapes independently
// of the transcript canonicalization.
//
// Ownership boundary: these signed-payload codecs live here, not in
// hellas-adaptors. The reciprocal — converting to/from provider wire
// formats (OpenAI, Anthropic, SSE) — is adaptors' job and must never
// appear in this crate. rpc does not depend on adaptors; the vocabulary
// (crate::output) flows the other way. Rule of thumb: signed bytes → rpc,
// vendor-HTTP bytes → adaptors.
// ---------------------------------------------------------------------

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;

use crate::output::{
    OutputEvent, Provenance, StopReason, StructuredDelta, TextChannel, ToolCallArgumentsDelta,
    ToolCallEnd, ToolCallStart, Usage,
};
use crate::protocol::value::{CanonicalDecodeError, decode_canonical_dag_cbor};
use crate::{DagCborEncodeError, canonical_dag_cbor};

const EVENT_CODEC: &str = "hellas.fetch.output.event.v6";
const TERMINAL_CODEC: &str = "hellas.fetch.output.terminal.v5";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum FetchEventPayload {
    TextDelta {
        index: u64,
        delta: String,
        channel: TextChannel,
    },
    ToolCallStart {
        index: u64,
        id: Option<String>,
        name: String,
    },
    ToolCallArgumentsDelta {
        index: u64,
        delta: String,
    },
    ToolCallEnd {
        index: u64,
        arguments: JsonValue,
        namespace: Option<String>,
        incomplete: bool,
    },
    StructuredOutputDelta(StructuredDelta),
    Adaptor(crate::output::AdaptorEvent),
    ProviderItem(crate::output::ProviderItem),
    TextAnnotation(JsonValue),
    ReasoningItem(crate::output::ReasoningItem),
    Logprobs(Vec<crate::output::TokenLogprob>),
    Usage(Usage),
    Provenance(Provenance),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum FetchTerminalPayload {
    Http {
        framing: hellas_fetch::http::HttpFraming,
    },
    Finished {
        stop_reason: StopReason,
        usage: Option<Usage>,
        billable_units: u64,
    },
}

pub fn encode_fetch_event_payload(event: &OutputEvent) -> Result<Vec<u8>, FetchPayloadError> {
    let payload = FetchEventPayload::try_from(event)?;
    canonical_dag_cbor(&(EVENT_CODEC, payload)).map_err(FetchPayloadError::Encode)
}

pub fn decode_fetch_event_payload(bytes: &[u8]) -> Result<OutputEvent, FetchPayloadError> {
    let (codec, payload): (String, FetchEventPayload) = decode_canonical_dag_cbor(bytes)?;
    if codec != EVENT_CODEC {
        return Err(FetchPayloadError::CodecMismatch {
            expected: EVENT_CODEC,
            actual: codec,
        });
    }
    payload.try_into()
}

pub fn encode_fetch_terminal_payload(event: &OutputEvent) -> Result<Vec<u8>, FetchPayloadError> {
    let payload = match event {
        OutputEvent::Finished {
            stop_reason: StopReason::Cancelled,
            ..
        } => return Err(FetchPayloadError::CancelledTerminal),
        OutputEvent::Finished { stop_reason, usage } => FetchTerminalPayload::Finished {
            stop_reason: *stop_reason,
            usage: *usage,
            billable_units: fetch_billable_units(*usage),
        },
        OutputEvent::Error { .. } => return Err(FetchPayloadError::FailureAsTerminal),
        _ => return Err(FetchPayloadError::NonTerminalAsTerminal),
    };
    canonical_dag_cbor(&(TERMINAL_CODEC, payload)).map_err(FetchPayloadError::Encode)
}

pub fn encode_http_terminal(
    framing: hellas_fetch::http::HttpFraming,
) -> Result<Vec<u8>, FetchPayloadError> {
    canonical_dag_cbor(&(TERMINAL_CODEC, FetchTerminalPayload::Http { framing }))
        .map_err(FetchPayloadError::Encode)
}

pub fn decode_fetch_terminal_payload(
    bytes: &[u8],
) -> Result<FetchTerminalPayload, FetchPayloadError> {
    let (codec, payload): (String, FetchTerminalPayload) = decode_canonical_dag_cbor(bytes)?;
    if codec != TERMINAL_CODEC {
        return Err(FetchPayloadError::CodecMismatch {
            expected: TERMINAL_CODEC,
            actual: codec,
        });
    }
    let FetchTerminalPayload::Finished {
        stop_reason,
        usage,
        billable_units,
    } = &payload
    else {
        return Ok(payload);
    };
    if *stop_reason == StopReason::Cancelled {
        return Err(FetchPayloadError::CancelledTerminal);
    }
    let expected = fetch_billable_units(*usage);
    if *billable_units != expected {
        return Err(FetchPayloadError::BillableUnitsMismatch {
            expected,
            actual: *billable_units,
        });
    }
    Ok(payload)
}

fn fetch_billable_units(usage: Option<Usage>) -> u64 {
    usage
        .and_then(|usage| {
            usage
                .output_tokens
                .or(usage.total_tokens)
                .or(usage.input_tokens)
        })
        .unwrap_or_default()
}

impl FetchTerminalPayload {
    pub fn to_output_event(&self) -> OutputEvent {
        match self {
            Self::Http { .. } => OutputEvent::Finished {
                stop_reason: StopReason::EndOfText,
                usage: None,
            },
            Self::Finished {
                stop_reason, usage, ..
            } => OutputEvent::Finished {
                stop_reason: *stop_reason,
                usage: *usage,
            },
        }
    }

    pub const fn billable_units(&self) -> u64 {
        match self {
            Self::Http { .. } => 0,
            Self::Finished { billable_units, .. } => *billable_units,
        }
    }
}

impl TryFrom<&OutputEvent> for FetchEventPayload {
    type Error = FetchPayloadError;

    fn try_from(event: &OutputEvent) -> Result<Self, Self::Error> {
        match event {
            OutputEvent::TextDelta {
                index,
                delta,
                channel,
            } => Ok(Self::TextDelta {
                index: (*index)
                    .try_into()
                    .map_err(|_| FetchPayloadError::IndexOutOfRange)?,
                delta: delta.clone(),
                channel: channel.clone(),
            }),
            OutputEvent::ToolCallStart(ToolCallStart { index, id, name }) => {
                Ok(Self::ToolCallStart {
                    index: (*index)
                        .try_into()
                        .map_err(|_| FetchPayloadError::IndexOutOfRange)?,
                    id: id.clone(),
                    name: name.clone(),
                })
            }
            OutputEvent::ToolCallArgumentsDelta(ToolCallArgumentsDelta { index, delta }) => {
                Ok(Self::ToolCallArgumentsDelta {
                    index: (*index)
                        .try_into()
                        .map_err(|_| FetchPayloadError::IndexOutOfRange)?,
                    delta: delta.clone(),
                })
            }
            OutputEvent::ToolCallEnd(ToolCallEnd {
                index,
                arguments,
                namespace,
                incomplete,
            }) => Ok(Self::ToolCallEnd {
                index: (*index)
                    .try_into()
                    .map_err(|_| FetchPayloadError::IndexOutOfRange)?,
                arguments: arguments.clone(),
                namespace: namespace.clone(),
                incomplete: *incomplete,
            }),
            OutputEvent::StructuredOutputDelta(delta) => {
                Ok(Self::StructuredOutputDelta(delta.clone()))
            }
            OutputEvent::Adaptor(event) => Ok(Self::Adaptor(event.clone())),
            OutputEvent::ProviderItem(item) => Ok(Self::ProviderItem(item.clone())),
            OutputEvent::TextAnnotation(annotation) => Ok(Self::TextAnnotation(annotation.clone())),
            OutputEvent::ReasoningItem(item) => Ok(Self::ReasoningItem(item.clone())),
            OutputEvent::Logprobs(tokens) => Ok(Self::Logprobs(tokens.clone())),
            OutputEvent::Usage(usage) => Ok(Self::Usage(*usage)),
            OutputEvent::Provenance(provenance) => Ok(Self::Provenance(provenance.clone())),
            OutputEvent::StopSequence(_) | OutputEvent::TextPart { .. } => {
                Err(FetchPayloadError::Unsigned)
            }
            OutputEvent::Finished { .. } | OutputEvent::Error { .. } => {
                Err(FetchPayloadError::TerminalAsEvent)
            }
        }
    }
}

impl TryFrom<FetchEventPayload> for OutputEvent {
    type Error = FetchPayloadError;

    fn try_from(payload: FetchEventPayload) -> Result<Self, FetchPayloadError> {
        match payload {
            FetchEventPayload::TextDelta {
                index,
                delta,
                channel,
            } => Ok(Self::TextDelta {
                index: usize::try_from(index).map_err(|_| FetchPayloadError::IndexOutOfRange)?,
                delta,
                channel,
            }),
            FetchEventPayload::ToolCallStart { index, id, name } => {
                Ok(Self::ToolCallStart(ToolCallStart {
                    index: usize::try_from(index)
                        .map_err(|_| FetchPayloadError::IndexOutOfRange)?,
                    id,
                    name,
                }))
            }
            FetchEventPayload::ToolCallArgumentsDelta { index, delta } => {
                Ok(Self::ToolCallArgumentsDelta(ToolCallArgumentsDelta {
                    index: usize::try_from(index)
                        .map_err(|_| FetchPayloadError::IndexOutOfRange)?,
                    delta,
                }))
            }
            FetchEventPayload::ToolCallEnd {
                index,
                arguments,
                namespace,
                incomplete,
            } => Ok(Self::ToolCallEnd(ToolCallEnd {
                index: usize::try_from(index).map_err(|_| FetchPayloadError::IndexOutOfRange)?,
                arguments,
                namespace,
                incomplete,
            })),
            FetchEventPayload::StructuredOutputDelta(delta) => {
                Ok(Self::StructuredOutputDelta(delta))
            }
            FetchEventPayload::Adaptor(event) => Ok(Self::Adaptor(event)),
            FetchEventPayload::ProviderItem(item) => Ok(Self::ProviderItem(item)),
            FetchEventPayload::TextAnnotation(annotation) => Ok(Self::TextAnnotation(annotation)),
            FetchEventPayload::ReasoningItem(item) => Ok(Self::ReasoningItem(item)),
            FetchEventPayload::Logprobs(tokens) => Ok(Self::Logprobs(tokens)),
            FetchEventPayload::Usage(usage) => Ok(Self::Usage(usage)),
            FetchEventPayload::Provenance(provenance) => Ok(Self::Provenance(provenance)),
        }
    }
}

#[derive(Debug, Error)]
pub enum FetchPayloadError {
    #[error("fetch payload encode failed: {0}")]
    Encode(#[from] DagCborEncodeError),
    #[error("fetch payload decode failed: {0}")]
    Decode(#[from] CanonicalDecodeError),
    #[error("fetch payload codec mismatch: expected {expected}, got {actual}")]
    CodecMismatch {
        expected: &'static str,
        actual: String,
    },
    #[error("a gateway-only event has no signed encoding")]
    Unsigned,
    #[error("terminal fetch payload cannot be encoded as a stream event")]
    TerminalAsEvent,
    #[error("non-terminal fetch payload cannot be encoded as a terminal event")]
    NonTerminalAsTerminal,
    #[error("fetch cancellation is a failure")]
    CancelledTerminal,
    #[error("fetch failure cannot be signed as a success terminal")]
    FailureAsTerminal,
    #[error("fetch payload index does not fit this platform")]
    IndexOutOfRange,
    #[error("fetch billable_units must be {expected}, got {actual}")]
    BillableUnitsMismatch { expected: u64, actual: u64 },
}

#[cfg(test)]
mod payload_tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn overlong_tuple_header(canonical: &[u8]) -> Vec<u8> {
        assert_eq!(canonical[0], 0x82);
        let mut noncanonical = vec![0x98, 0x02];
        noncanonical.extend_from_slice(&canonical[1..]);
        noncanonical
    }

    #[test]
    fn event_payload_round_trip() {
        let event = OutputEvent::TextDelta {
            index: 2,
            delta: "hello".to_string(),
            channel: TextChannel::Reasoning,
        };

        let encoded = encode_fetch_event_payload(&event).unwrap();
        let decoded = decode_fetch_event_payload(&encoded).unwrap();

        assert_eq!(decoded, event);
    }

    #[test]
    fn canonical_reasoning_logprobs_and_namespace_round_trip() {
        for event in [
            OutputEvent::ReasoningItem(crate::output::ReasoningItem::Responses(
                serde_json::json!({"type":"reasoning","id":"rs_1","encrypted_content":"gAAA","summary":[]}),
            )),
            OutputEvent::Logprobs(vec![crate::output::TokenLogprob {
                token: "hi".to_string(),
                logprob: -0.25,
                bytes: Some(b"hi".to_vec()),
                top_logprobs: vec![crate::output::TokenLogprob {
                    token: "hey".to_string(),
                    logprob: -1.5,
                    bytes: None,
                    top_logprobs: Vec::new(),
                }],
            }]),
            OutputEvent::ToolCallEnd(ToolCallEnd {
                index: 1,
                arguments: serde_json::json!({"task":"x"}),
                namespace: Some("collaboration".to_string()),
                incomplete: true,
            }),
        ] {
            let encoded = encode_fetch_event_payload(&event).unwrap();
            assert_eq!(decode_fetch_event_payload(&encoded).unwrap(), event);
        }
    }

    #[test]
    fn event_payload_must_be_canonical_dag_cbor() {
        let canonical = encode_fetch_event_payload(&OutputEvent::TextDelta {
            index: 0,
            delta: "hello".to_string(),
            channel: TextChannel::Output,
        })
        .unwrap();
        let noncanonical = overlong_tuple_header(&canonical);
        assert!(matches!(
            decode_fetch_event_payload(&noncanonical),
            Err(FetchPayloadError::Decode(_))
        ));
    }

    #[test]
    fn terminal_payload_must_be_canonical_dag_cbor() {
        let canonical = encode_fetch_terminal_payload(&OutputEvent::Finished {
            stop_reason: StopReason::EndOfText,
            usage: None,
        })
        .unwrap();
        let noncanonical = overlong_tuple_header(&canonical);
        assert!(matches!(
            decode_fetch_terminal_payload(&noncanonical),
            Err(FetchPayloadError::Decode(_))
        ));
    }

    #[test]
    fn terminal_payload_round_trip() {
        let event = OutputEvent::Finished {
            stop_reason: StopReason::MaxOutputTokens,
            usage: Some(Usage {
                input_tokens: Some(3),
                output_tokens: Some(4),
                total_tokens: Some(7),
                ..Default::default()
            }),
        };

        let encoded = encode_fetch_terminal_payload(&event).unwrap();
        let decoded = decode_fetch_terminal_payload(&encoded).unwrap();

        assert_eq!(decoded.to_output_event(), event);
        assert_eq!(decoded.billable_units(), 4);

        let mut translated = event;
        let OutputEvent::Finished {
            usage: Some(usage), ..
        } = &mut translated
        else {
            panic!("expected terminal usage");
        };
        usage.cache_write_input_tokens = Some(1);
        assert_eq!(encode_fetch_terminal_payload(&translated).unwrap(), encoded);
    }

    #[test]
    fn cancelled_terminal_is_rejected_by_both_codec_directions() {
        let event = OutputEvent::Finished {
            stop_reason: StopReason::Cancelled,
            usage: None,
        };
        assert!(matches!(
            encode_fetch_terminal_payload(&event),
            Err(FetchPayloadError::CancelledTerminal)
        ));

        let bytes = serde_ipld_dagcbor::to_vec(&(
            TERMINAL_CODEC,
            FetchTerminalPayload::Finished {
                stop_reason: StopReason::Cancelled,
                usage: None,
                billable_units: 0,
            },
        ))
        .unwrap();
        assert!(matches!(
            decode_fetch_terminal_payload(&bytes),
            Err(FetchPayloadError::CancelledTerminal)
        ));
    }

    #[test]
    fn gateway_only_detail_has_no_signed_encoding() {
        for event in [
            OutputEvent::StopSequence("END".into()),
            OutputEvent::TextPart { index: 1, part: 2 },
        ] {
            assert!(matches!(
                encode_fetch_event_payload(&event).unwrap_err(),
                FetchPayloadError::Unsigned
            ));
        }
        let event = OutputEvent::TextDelta {
            index: 0,
            delta: "no".to_string(),
            channel: TextChannel::Refusal,
        };
        assert!(matches!(
            encode_fetch_event_payload(&event).unwrap_err(),
            FetchPayloadError::Encode(_)
        ));
    }

    #[test]
    fn terminal_payload_is_not_event_payload() {
        let event = OutputEvent::Finished {
            stop_reason: StopReason::EndOfText,
            usage: None,
        };

        assert!(matches!(
            encode_fetch_event_payload(&event).unwrap_err(),
            FetchPayloadError::TerminalAsEvent
        ));
    }

    #[test]
    fn event_payload_vector_is_pinned() {
        let event = OutputEvent::TextDelta {
            index: 0,
            delta: "hi".to_string(),
            channel: TextChannel::Output,
        };
        let actual = hex(&encode_fetch_event_payload(&event).unwrap());
        let expected = "82781c68656c6c61732e66657463682e6f75747075742e6576656e742e7636a1695465787444656c7461a36564656c746162686965696e64657800676368616e6e656c664f7574707574";
        assert_eq!(actual, expected);
    }
}
