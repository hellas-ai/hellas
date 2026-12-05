//! Sealed OpenAI Responses Fetch: the request lens, the upstream SSE
//! projector and the contract that names them.

use crate::{
    OutputEvent, ProviderItem, SseDecoder, StopReason, TextChannel, ToolCallArgumentsDelta,
    ToolCallEnd, ToolCallStart, Usage, WireEventData, WireStreamEvent,
};
use hellas_executor::{
    FetchAdaptorError, FetchAdaptorFactory, FetchAdaptorSession, FetchCall, FetchProjector,
    FetchRequestView, PreparedFetchRequest, ProjectedFetch,
};
use hellas_rpc::fetch::{
    MAX_FETCH_REQUEST_BODY_BYTES, encode_fetch_event_payload, encode_fetch_terminal_payload,
};
use hellas_rpc::protocol::invocation::responses::{Transport, check_fixed, force};
use hellas_rpc::protocol::value::CanonicalDecodeError;
use hellas_rpc::{ContentId, FetchContract, FetchEgress, FetchSchema, JsonBytes};
use serde::Deserialize;
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};

pub const OPENAI_RESPONSES_ENDPOINT: &str = "https://api.openai.com/v1/responses";

/// Exact request builder, driver, projector and egress implemented by this adapter.
pub fn responses_contract() -> Result<FetchContract, CanonicalDecodeError> {
    FetchContract::new(
        "openai-responses-0.0.4",
        FetchSchema::StatelessResponsesV1,
        "openai-responses-driver-0.0.3",
        FetchEgress::FixedHttps(OPENAI_RESPONSES_ENDPOINT.into()),
    )
}

#[derive(Clone, Copy, Debug)]
pub struct OpenAiResponsesAdaptorFactory(ContentId);

impl OpenAiResponsesAdaptorFactory {
    pub fn new() -> Result<Self, CanonicalDecodeError> {
        Ok(Self(responses_contract()?.manifest_id()))
    }
}

impl FetchAdaptorFactory for OpenAiResponsesAdaptorFactory {
    fn execution_environment(&self) -> ContentId {
        self.0
    }

    fn create(&self, request: &FetchCall) -> Result<FetchAdaptorSession, FetchAdaptorError> {
        let prepared = prepare_streaming_request(request)?;
        let request_view = FetchRequestView {
            service: request.service.clone(),
            method: request.method.clone(),
            model: Some(prepared.model.clone()),
            max_output_units: prepared.max_output_tokens,
        };
        Ok(FetchAdaptorSession {
            request_view,
            provider_request: PreparedFetchRequest::new(request, prepared.body),
            projector: Box::new(ResponsesProjector::default()),
        })
    }
}

struct PreparedResponsesRequest {
    body: JsonBytes,
    model: String,
    max_output_tokens: Option<u64>,
}

/// Forces the fields every stateless request has fixed and passes every other
/// field and input item on unchanged. What a request may set is the resource's
/// decision, checked on the signed request at admission
/// (`ResponsesResource::matches`).
fn prepare_streaming_request(
    request: &FetchCall,
) -> Result<PreparedResponsesRequest, FetchAdaptorError> {
    let body = request.body.as_bytes();
    if body.len() > MAX_FETCH_REQUEST_BODY_BYTES {
        return Err(fetch_failed("signed Fetch request body exceeds its limit"));
    }
    let JsonValue::Object(mut object) = hellas_rpc::json::unique_json(body)
        .map_err(|_| fetch_failed("invalid Responses request"))?
    else {
        return Err(fetch_failed("Responses request must be a JSON object"));
    };
    let model = object
        .get("model")
        .and_then(JsonValue::as_str)
        .filter(|model| !model.is_empty())
        .ok_or_else(|| fetch_failed("Responses model must be a nonempty string"))?
        .to_owned();
    let max_output_tokens = object
        .get("max_output_tokens")
        .map(|cap| {
            cap.as_u64()
                .filter(|cap| *cap > 0)
                .ok_or_else(|| fetch_failed("max_output_tokens must be a positive integer"))
        })
        .transpose()?;
    check_fixed(&object, Transport::Forced)
        .map_err(|_| fetch_failed("Responses request sets a field no shared request may set"))?;
    force(&mut object);
    let body = serde_json::to_vec(&object)
        .map_err(|_| fetch_failed("failed to rebuild Responses request"))?;
    if body.len() > MAX_FETCH_REQUEST_BODY_BYTES {
        return Err(fetch_failed(
            "rebuilt upstream Responses body exceeds its limit",
        ));
    }
    Ok(PreparedResponsesRequest {
        body: JsonBytes::new(body),
        model,
        max_output_tokens,
    })
}

/// The Responses stream events the projector reads: streamed text, function
/// calls, output items that carry text the stream did not deliver, text
/// annotations and the terminal. Any other output item, such as a built-in
/// tool call, is carried whole with its own events. Every other event type,
/// and every field not named here, is ignored, so the vendor can add events
/// and fields without breaking the stream.
#[derive(Deserialize)]
#[serde(tag = "type")]
enum StreamEvent {
    #[serde(rename = "response.output_text.delta")]
    TextDelta { output_index: usize, delta: String },
    #[serde(rename = "response.reasoning_summary_text.delta")]
    ReasoningDelta { output_index: usize, delta: String },
    #[serde(rename = "response.output_item.added")]
    ItemAdded {
        output_index: usize,
        item: OutputItem,
    },
    #[serde(rename = "response.function_call_arguments.delta")]
    ArgumentsDelta { output_index: usize, delta: String },
    #[serde(rename = "response.output_item.done")]
    ItemDone {
        output_index: usize,
        item: OutputItem,
    },
    #[serde(rename = "response.output_text.annotation.added")]
    Annotation { annotation: JsonValue },
    #[serde(rename = "response.completed")]
    Completed { response: TerminalResponse },
    #[serde(rename = "response.incomplete")]
    Incomplete { response: TerminalResponse },
    #[serde(rename = "response.failed")]
    Failed {},
    #[serde(rename = "error")]
    Error {},
    #[serde(other)]
    Ignored,
}

#[derive(Deserialize)]
#[serde(tag = "type")]
enum OutputItem {
    #[serde(rename = "message")]
    Message {
        #[serde(default)]
        content: Vec<TextPart>,
    },
    #[serde(rename = "reasoning")]
    Reasoning {
        #[serde(default)]
        summary: Vec<TextPart>,
    },
    #[serde(rename = "function_call")]
    FunctionCall {
        call_id: String,
        name: String,
        #[serde(default)]
        arguments: String,
    },
    #[serde(other)]
    Ignored,
}

/// A text part of a message (`output_text`) or of a reasoning summary
/// (`summary_text`). Other parts carry nothing the projection emits.
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TextPart {
    #[serde(rename = "output_text")]
    Output { text: String },
    #[serde(rename = "summary_text")]
    Summary { text: String },
    #[serde(other)]
    Ignored,
}

#[derive(Deserialize)]
struct TerminalResponse {
    usage: Option<VendorUsage>,
    incomplete_details: Option<IncompleteDetails>,
}

/// The vendor reports cached input inside `input_tokens`, with the cached
/// share as a detail.
#[derive(Deserialize)]
struct VendorUsage {
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    total_tokens: Option<u64>,
    input_tokens_details: Option<InputTokensDetails>,
}

#[derive(Deserialize)]
struct InputTokensDetails {
    cached_tokens: Option<u64>,
}

#[derive(Deserialize)]
struct IncompleteDetails {
    reason: Option<String>,
}

struct FunctionCall {
    index: usize,
    arguments: String,
    streamed: bool,
    ended: bool,
}

struct CarriedFunctionCall {
    id: String,
    namespace: Option<String>,
    arguments: String,
    added: bool,
    ended: bool,
}

/// Projects an OpenAI Responses event stream into the standard output events.
/// It is strict about how the stream ends (a completed terminal, or an
/// incomplete terminal for the output cap, either with usage) and lenient
/// about everything else. Hellas checks the projected transcript against the
/// signed limits and meters the terminal usage.
#[derive(Default)]
pub struct ResponsesProjector {
    decoder: SseDecoder,
    preserve_function_call_namespaces: bool,
    /// Output items whose text arrived as deltas; their done item repeats it.
    streamed: BTreeSet<usize>,
    /// Function calls by output index.
    calls: BTreeMap<usize, FunctionCall>,
    /// Provider function items carried without losing their namespace, by output index.
    carried_calls: BTreeMap<usize, CarriedFunctionCall>,
    /// Output items carried whole: id and item type.
    carried: BTreeMap<String, String>,
    terminal: Option<OutputEvent>,
}

impl ResponsesProjector {
    /// Preserve the namespaces of vendor function calls in recipient Responses events.
    pub fn with_function_call_namespaces() -> Self {
        Self {
            preserve_function_call_namespaces: true,
            ..Self::default()
        }
    }

    fn frame(&mut self, frame: WireStreamEvent) -> Result<Vec<OutputEvent>, FetchAdaptorError> {
        let value: JsonValue = match frame.data {
            WireEventData::Text(text) if text.trim() == "[DONE]" => return Ok(Vec::new()),
            WireEventData::Text(text) => serde_json::from_str(&text),
            WireEventData::Bytes(bytes) => serde_json::from_slice(&bytes),
            WireEventData::Json(value) => Ok(value),
        }
        .map_err(|_| fetch_failed("invalid Responses SSE JSON"))?;
        let event = StreamEvent::deserialize(&value)
            .map_err(|_| fetch_failed("malformed Responses stream event"))?;
        if self.terminal.is_some() && !matches!(event, StreamEvent::Ignored) {
            return Err(fetch_failed(
                "Responses stream continued after its terminal",
            ));
        }
        match event {
            StreamEvent::TextDelta {
                output_index,
                delta,
            } => Ok(self.text(output_index, delta, TextChannel::Output)),
            StreamEvent::ReasoningDelta {
                output_index,
                delta,
            } => Ok(self.text(output_index, delta, TextChannel::Reasoning)),
            StreamEvent::ItemAdded {
                output_index,
                item: OutputItem::FunctionCall { call_id, .. },
            } if self.preserve_function_call_namespaces => {
                Ok(self.carry_function_item(&value["item"], output_index, call_id, false))
            }
            StreamEvent::ItemAdded {
                output_index,
                item: OutputItem::FunctionCall { call_id, name, .. },
            } => Ok(self.start_call(output_index, call_id, name)),
            StreamEvent::ItemAdded {
                item: OutputItem::Ignored,
                ..
            } => Ok(self.carry(&value, ProviderItem::Added)),
            StreamEvent::ItemAdded { .. } => Ok(Vec::new()),
            StreamEvent::ArgumentsDelta {
                output_index,
                delta,
            } => {
                if let Some(call) = self.carried_calls.get_mut(&output_index) {
                    if call.ended {
                        return Ok(Vec::new());
                    }
                    call.arguments.push_str(&delta);
                    return Ok(vec![OutputEvent::ProviderItem(ProviderItem::Event(
                        serde_json::json!({"type":"response.function_call_arguments.delta","item_id":call.id,"delta":delta}),
                    ))]);
                }
                let call = self
                    .calls
                    .get_mut(&output_index)
                    .ok_or_else(|| fetch_failed("function arguments for an unknown call"))?;
                call.streamed = true;
                call.arguments.push_str(&delta);
                Ok(vec![OutputEvent::ToolCallArgumentsDelta(
                    ToolCallArgumentsDelta {
                        index: call.index,
                        delta,
                    },
                )])
            }
            StreamEvent::ItemDone {
                item: OutputItem::Ignored,
                ..
            } => Ok(self.carry(&value, ProviderItem::Done)),
            StreamEvent::ItemDone {
                output_index,
                item: OutputItem::FunctionCall { call_id, .. },
            } if self.preserve_function_call_namespaces => {
                Ok(self.carry_function_item(&value["item"], output_index, call_id, true))
            }
            StreamEvent::ItemDone { output_index, item } => Ok(self.item_done(output_index, item)),
            StreamEvent::Annotation { annotation } => {
                Ok(vec![OutputEvent::TextAnnotation(annotation)])
            }
            StreamEvent::Completed { response } => {
                let stop_reason = if self.calls.is_empty() && self.carried_calls.is_empty() {
                    StopReason::EndOfText
                } else {
                    StopReason::ToolCall
                };
                self.finish_with(response, stop_reason)
            }
            StreamEvent::Incomplete { response } => {
                let reason = response
                    .incomplete_details
                    .as_ref()
                    .and_then(|details| details.reason.as_deref());
                // The vendor reports usage for an incomplete response, and what
                // it processed is charged whatever the reason.
                let stop_reason = match reason {
                    Some("max_output_tokens") => StopReason::MaxOutputTokens,
                    Some("content_filter") => StopReason::ContentFilter,
                    _ => {
                        return Err(fetch_failed(
                            "Responses stream is incomplete for an unknown reason",
                        ));
                    }
                };
                self.finish_with(response, stop_reason)
            }
            StreamEvent::Failed {} | StreamEvent::Error {} => {
                Err(FetchAdaptorError::upstream("upstream Responses failure"))
            }
            StreamEvent::Ignored
                if self.preserve_function_call_namespaces
                    && value["type"] == "response.function_call_arguments.done" =>
            {
                if let Some(index) = value["output_index"]
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    && let Some(call) = self.carried_calls.get_mut(&index)
                    && !call.ended
                    && let Some(arguments) = value["arguments"].as_str()
                {
                    call.arguments = arguments.to_owned();
                }
                Ok(Vec::new())
            }
            // Only the item's own events (`response.<item type>.*`) are carried.
            StreamEvent::Ignored
                if value
                    .get("item_id")
                    .and_then(JsonValue::as_str)
                    .and_then(|id| self.carried.get(id))
                    .zip(value.get("type").and_then(JsonValue::as_str))
                    .is_some_and(|(kind, event)| {
                        event
                            .strip_prefix("response.")
                            .and_then(|rest| rest.strip_prefix(kind.as_str()))
                            .is_some_and(|rest| {
                                rest.strip_prefix('.').is_some_and(|phase| {
                                    !phase.is_empty()
                                        && phase.bytes().all(|b| {
                                            b.is_ascii_lowercase() || b == b'_' || b == b'.'
                                        })
                                })
                            })
                    }) =>
            {
                let mut event = value;
                if let Some(object) = event.as_object_mut() {
                    object.remove("sequence_number");
                }
                Ok(vec![OutputEvent::ProviderItem(ProviderItem::Event(event))])
            }
            StreamEvent::Ignored => {
                tracing::debug!(
                    event_type = value.get("type").and_then(JsonValue::as_str),
                    "ignoring unknown Responses stream event"
                );
                Ok(Vec::new())
            }
        }
    }

    // Carry every opted-in function item from its first event. A provider can
    // supply the namespace only when it completes the item.
    fn carry_function_item(
        &mut self,
        item: &JsonValue,
        output_index: usize,
        call_id: String,
        complete: bool,
    ) -> Vec<OutputEvent> {
        let call = self
            .carried_calls
            .entry(output_index)
            .or_insert_with(|| CarriedFunctionCall {
                id: item["id"].as_str().unwrap_or(&call_id).to_owned(),
                namespace: None,
                arguments: String::new(),
                added: false,
                ended: false,
            });
        if call.ended {
            return Vec::new();
        }
        if let Some(namespace) = item["namespace"].as_str().filter(|name| !name.is_empty()) {
            call.namespace = Some(namespace.to_owned());
        }
        let mut forwarded = serde_json::json!({
            "type":"function_call", "id":call.id, "call_id":call_id,
            "name":item["name"], "arguments":"", "status":"in_progress",
        });
        if let Some(namespace) = &call.namespace {
            forwarded["namespace"] = JsonValue::String(namespace.clone());
        }
        let mut events = Vec::new();
        if !call.added {
            call.added = true;
            events.push(OutputEvent::ProviderItem(ProviderItem::Added(
                forwarded.clone(),
            )));
        }
        if complete {
            call.ended = true;
            if let Some(arguments) = item["arguments"].as_str().filter(|args| !args.is_empty()) {
                call.arguments = arguments.to_owned();
            }
            events.push(OutputEvent::ProviderItem(ProviderItem::Event(
                serde_json::json!({
                    "type":"response.function_call_arguments.done", "item_id":call.id,
                    "arguments":call.arguments,
                }),
            )));
            forwarded["arguments"] = JsonValue::String(call.arguments.clone());
            let status = match item["status"].as_str() {
                Some("incomplete") => "incomplete",
                _ => "completed",
            };
            forwarded["status"] = JsonValue::String(status.into());
            events.push(OutputEvent::ProviderItem(ProviderItem::Done(forwarded)));
        }
        events
    }

    /// An output item the projection does not decompose, as the provider sent it.
    fn carry(
        &mut self,
        value: &JsonValue,
        phase: fn(JsonValue) -> ProviderItem,
    ) -> Vec<OutputEvent> {
        let item = value.get("item").cloned().unwrap_or_default();
        // The item type names the recipient's events, so it is bounded like them.
        let Some(kind) = item.get("type").and_then(JsonValue::as_str).filter(|kind| {
            (1..=64).contains(&kind.len())
                && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        }) else {
            return Vec::new();
        };
        if let Some(id) = item.get("id").and_then(JsonValue::as_str) {
            self.carried.insert(id.to_owned(), kind.to_owned());
        }
        vec![OutputEvent::ProviderItem(phase(item))]
    }

    fn text(&mut self, index: usize, delta: String, channel: TextChannel) -> Vec<OutputEvent> {
        self.streamed.insert(index);
        vec![OutputEvent::TextDelta {
            index,
            delta,
            channel,
        }]
    }

    fn start_call(&mut self, output_index: usize, id: String, name: String) -> Vec<OutputEvent> {
        if self.calls.contains_key(&output_index) {
            return Vec::new();
        }
        let index = self.calls.len();
        self.calls.insert(
            output_index,
            FunctionCall {
                index,
                arguments: String::new(),
                streamed: false,
                ended: false,
            },
        );
        vec![OutputEvent::ToolCallStart(ToolCallStart {
            index,
            id: Some(id),
            name,
        })]
    }

    fn item_done(&mut self, output_index: usize, item: OutputItem) -> Vec<OutputEvent> {
        let (parts, channel) = match item {
            OutputItem::Message { content } => (content, TextChannel::Output),
            OutputItem::Reasoning { summary } => (summary, TextChannel::Reasoning),
            OutputItem::FunctionCall {
                call_id,
                name,
                arguments,
            } => {
                let mut output = self.start_call(output_index, call_id, name);
                let call = self
                    .calls
                    .get_mut(&output_index)
                    .expect("start_call registered the call");
                if call.ended {
                    return output;
                }
                if !call.streamed && !arguments.is_empty() {
                    call.arguments = arguments;
                    output.push(OutputEvent::ToolCallArgumentsDelta(
                        ToolCallArgumentsDelta {
                            index: call.index,
                            delta: call.arguments.clone(),
                        },
                    ));
                }
                call.ended = true;
                output.push(OutputEvent::ToolCallEnd(ToolCallEnd {
                    index: call.index,
                    arguments: decode_arguments(&call.arguments),
                }));
                return output;
            }
            OutputItem::Ignored => return Vec::new(),
        };
        if self.streamed.contains(&output_index) {
            return Vec::new();
        }
        parts
            .into_iter()
            .filter_map(|part| match part {
                TextPart::Output { text } | TextPart::Summary { text } if !text.is_empty() => {
                    Some(OutputEvent::TextDelta {
                        index: output_index,
                        delta: text,
                        channel: channel.clone(),
                    })
                }
                _ => None,
            })
            .collect()
    }

    fn finish_with(
        &mut self,
        response: TerminalResponse,
        stop_reason: StopReason,
    ) -> Result<Vec<OutputEvent>, FetchAdaptorError> {
        let usage = response
            .usage
            .filter(|usage| usage.output_tokens.is_some())
            .map(|usage| Usage {
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
                total_tokens: usage.total_tokens,
                cached_input_tokens: usage
                    .input_tokens_details
                    .and_then(|details| details.cached_tokens),
            })
            .ok_or_else(|| fetch_failed("Responses terminal has no output token usage"))?;
        self.terminal = Some(OutputEvent::Finished {
            stop_reason,
            usage: Some(usage),
        });
        Ok(Vec::new())
    }

    fn frames(
        &mut self,
        frames: Vec<WireStreamEvent>,
    ) -> Result<Vec<ProjectedFetch>, FetchAdaptorError> {
        let mut events = Vec::new();
        for frame in frames {
            events.extend(self.frame(frame)?);
        }
        events
            .iter()
            .map(|event| {
                encode_fetch_event_payload(event)
                    .map(ProjectedFetch::Event)
                    .map_err(fetch_payload_error)
            })
            .collect()
    }
}

impl FetchProjector for ResponsesProjector {
    fn project(&mut self, bytes: &[u8]) -> Result<Vec<ProjectedFetch>, FetchAdaptorError> {
        let frames = self
            .decoder
            .push(bytes)
            .map_err(|_| fetch_failed("invalid Responses SSE framing"))?;
        self.frames(frames)
    }

    /// The terminal is released only at EOF, after every frame was read.
    fn finish(&mut self) -> Result<Vec<ProjectedFetch>, FetchAdaptorError> {
        let frames = self
            .decoder
            .finish()
            .map_err(|_| fetch_failed("invalid Responses SSE framing"))?;
        let mut projected = self.frames(frames)?;
        let terminal = self
            .terminal
            .take()
            .ok_or_else(|| fetch_failed("Responses stream ended without a terminal"))?;
        projected.push(ProjectedFetch::Terminal(
            encode_fetch_terminal_payload(&terminal).map_err(fetch_payload_error)?,
        ));
        Ok(projected)
    }
}

fn decode_arguments(arguments: &str) -> JsonValue {
    serde_json::from_str(arguments).unwrap_or_else(|_| JsonValue::String(arguments.to_string()))
}

fn fetch_payload_error(_: impl std::fmt::Display) -> FetchAdaptorError {
    fetch_failed("fetch payload encoding failed")
}

fn fetch_failed(message: &'static str) -> FetchAdaptorError {
    FetchAdaptorError::failed(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_auth::Digest;
    use hellas_rpc::InputCommitment;
    use serde_json::json;

    const TEST_MODEL: &str = "gpt-5.5-codex";

    fn call(body: Vec<u8>) -> FetchCall {
        FetchCall::new(
            "codex",
            "responses",
            JsonBytes::new(body),
            InputCommitment::from_digest(Digest::from_bytes([7; 32])),
        )
    }

    fn basic_request() -> FetchCall {
        call(
            format!(r#"{{"model":"{TEST_MODEL}","input":"hi","max_output_tokens":8}}"#)
                .into_bytes(),
        )
    }

    fn create(
        environment: hellas_rpc::FetchContract,
        body: &[u8],
    ) -> Result<FetchAdaptorSession, FetchAdaptorError> {
        assert_eq!(environment, responses_contract().unwrap());
        OpenAiResponsesAdaptorFactory::new()
            .unwrap()
            .create(&call(body.to_vec()))
    }

    fn message_item(id: &str, status: &str, text: Option<&str>) -> JsonValue {
        let content = text
            .map(|text| {
                vec![json!({
                    "type": "output_text",
                    "text": text,
                    "annotations": [],
                })]
            })
            .unwrap_or_default();
        json!({
            "type": "message",
            "id": id,
            "status": status,
            "role": "assistant",
            "content": content,
        })
    }

    fn base_events() -> Vec<JsonValue> {
        vec![
            json!({
                "type": "response.created",
                "response": {
                    "id": "resp_1",
                    "object": "response",
                    "status": "in_progress",
                    "model": TEST_MODEL,
                    "output": [],
                },
            }),
            json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": message_item("msg_1", "in_progress", None),
            }),
            json!({
                "type": "response.content_part.added",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "part": {"type": "output_text", "text": "", "annotations": []},
            }),
            json!({
                "type": "response.output_text.delta",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "delta": "hel",
            }),
            json!({
                "type": "response.output_text.delta",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "delta": "lo",
            }),
            json!({
                "type": "response.output_text.done",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "text": "hello",
            }),
            json!({
                "type": "response.content_part.done",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "part": {"type": "output_text", "text": "hello", "annotations": []},
            }),
            json!({
                "type": "response.output_item.done",
                "output_index": 0,
                "item": message_item("msg_1", "completed", Some("hello")),
            }),
            json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_1",
                    "object": "response",
                    "status": "completed",
                    "model": TEST_MODEL,
                    "output": [message_item("msg_1", "completed", Some("hello"))],
                    "usage": {
                        "input_tokens": 1,
                        "output_tokens": 2,
                        "total_tokens": 3,
                    },
                },
            }),
        ]
    }

    fn sse(events: &[JsonValue]) -> Vec<u8> {
        let mut bytes = String::new();
        for event in events {
            let event_type = event["type"].as_str().expect("test event type");
            bytes.push_str("event: ");
            bytes.push_str(event_type);
            bytes.push('\n');
            bytes.push_str("data: ");
            bytes.push_str(&serde_json::to_string(event).unwrap());
            bytes.push_str("\n\n");
        }
        bytes.into_bytes()
    }

    fn project_all(chunks: &[&[u8]]) -> Result<Vec<ProjectedFetch>, FetchAdaptorError> {
        let mut projector = ResponsesProjector::default();
        let mut projected = Vec::new();
        for chunk in chunks {
            projected.extend(projector.project(chunk)?);
        }
        projected.extend(projector.finish()?);
        Ok(projected)
    }

    fn project_events(events: &[JsonValue]) -> Result<Vec<ProjectedFetch>, FetchAdaptorError> {
        project_all(&[&sse(events)])
    }

    fn incomplete(mut events: Vec<JsonValue>, reason: &str) -> Vec<JsonValue> {
        let terminal = events.last_mut().unwrap();
        terminal["type"] = json!("response.incomplete");
        terminal["response"]["status"] = json!("incomplete");
        terminal["response"]["incomplete_details"] = json!({"reason": reason});
        events
    }

    fn assert_rejected(body: &[u8], expected: &str) {
        let Err(error) = create(responses_contract().unwrap(), body) else {
            panic!("unsafe request accepted: {}", String::from_utf8_lossy(body));
        };
        assert!(
            error.to_string().contains(expected),
            "{error} did not contain {expected:?}"
        );
    }

    fn assert_bounded_projector_failure(error: FetchAdaptorError) -> String {
        const PREFIX: &str = "fetch adaptor failed: ";
        let rendered = error.to_string();
        let diagnostic = rendered
            .strip_prefix(PREFIX)
            .unwrap_or_else(|| panic!("unexpected Fetch adaptor error: {rendered}"));
        assert!(
            diagnostic.len() <= 512,
            "{}-byte diagnostic exceeded the {}-byte limit: {diagnostic}",
            diagnostic.len(),
            512,
        );
        rendered
    }

    #[test]
    fn the_lens_forwards_every_field_and_item_and_forces_transport() {
        let request = json!({
            "model": TEST_MODEL,
            "input": [
                {"type": "message", "role": "user", "content": "find it"},
                {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "opaque"},
                {"type": "function_call", "call_id": "call_1", "name": "lookup", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "call_1", "output": "ok"},
            ],
            "tools": [{"type": "web_search"}, {"type": "function", "name": "lookup", "parameters": {}}],
            "include": ["reasoning.encrypted_content"],
            "prompt_cache_key": "session-1",
            "reasoning": {"effort": "high", "summary": "auto"},
            "parallel_tool_calls": true,
            "a_future_field": {"nested": [1, 2.5, "x"]},
            "max_output_tokens": 8,
            "stream_options": {"include_obfuscation": true},
            "store": false,
            "service_tier": "priority",
        });
        let mut body = request.clone();
        body["stream_options"]["include_obfuscation"] = json!(false);
        let session = create(
            responses_contract().unwrap(),
            &serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let mut expected = body;
        expected["stream"] = json!(true);
        // The account's default tier, whatever the request asked for.
        expected.as_object_mut().unwrap().remove("service_tier");
        let forwarded: JsonValue =
            serde_json::from_slice(session.provider_request.body.as_bytes()).unwrap();
        assert_eq!(forwarded, expected);
        assert_eq!(session.request_view.model.as_deref(), Some(TEST_MODEL));
        assert_eq!(session.request_view.max_output_units, Some(8));
        assert_rejected(
            &serde_json::to_vec(&request).unwrap(),
            "no shared request may set",
        );
    }

    /// A Codex CLI turn, with the cap its recipient's gateway adds, reaches
    /// the vendor with every field and input item unchanged.
    #[test]
    fn the_lens_forwards_a_codex_cli_turn_intact() {
        let mut turn: JsonValue = serde_json::from_str(include_str!(
            "../../../tests/fixtures/agents/codex-cli-responses.json"
        ))
        .unwrap();
        turn["max_output_tokens"] = json!(8);
        let session = create(
            responses_contract().unwrap(),
            &serde_json::to_vec(&turn).unwrap(),
        )
        .unwrap();
        let mut expected = turn;
        expected["stream_options"] = json!({"include_obfuscation": false});
        let forwarded: JsonValue =
            serde_json::from_slice(session.provider_request.body.as_bytes()).unwrap();
        assert_eq!(forwarded, expected);
    }

    #[test]
    fn the_lens_refuses_what_every_request_has_fixed() {
        for fields in [
            json!({"store": true}),
            json!({"stream": false}),
            json!({"stream_options": {"include_obfuscation": true}}),
            json!({"previous_response_id": "resp_1"}),
            json!({"conversation": "conv_1"}),
            json!({"prompt": {"id": "pmpt_1"}}),
            json!({"background": true}),
        ] {
            let mut request = json!({"model": TEST_MODEL, "input": "hi", "max_output_tokens": 8});
            for (key, value) in fields.as_object().unwrap() {
                request[key] = value.clone();
            }
            assert_rejected(
                &serde_json::to_vec(&request).unwrap(),
                "no shared request may set",
            );
        }
        for body in [
            br#"{"model":"","input":"hi"}"#.as_slice(),
            br#"{"model":"m","input":"hi","max_output_tokens":0}"#,
            br#"{"model":"m","model":"m","input":"hi"}"#,
            br#"[]"#,
        ] {
            assert_rejected(body, "");
        }
    }

    fn request_of_exact_size(size: usize, force_fields: bool) -> Vec<u8> {
        let prefix = br#"{"model":"m","input":""#;
        let suffix = if force_fields {
            br#"","stream":true,"store":false,"stream_options":{"include_obfuscation":false}}"#
                .as_slice()
        } else {
            br#""}"#.as_slice()
        };
        assert!(size >= prefix.len() + suffix.len());
        let mut body = Vec::with_capacity(size);
        body.extend_from_slice(prefix);
        body.resize(size - suffix.len(), b'a');
        body.extend_from_slice(suffix);
        assert_eq!(body.len(), size);
        body
    }

    #[test]
    fn request_body_limits_accept_exact_boundary_and_reject_each_oversize_path() {
        let exact = request_of_exact_size(MAX_FETCH_REQUEST_BODY_BYTES, true);
        create(responses_contract().unwrap(), &exact).unwrap();

        let caller_oversize = request_of_exact_size(MAX_FETCH_REQUEST_BODY_BYTES + 1, true);
        assert_rejected(&caller_oversize, "signed Fetch request body exceeds");

        let rebuilt_oversize = request_of_exact_size(MAX_FETCH_REQUEST_BODY_BYTES, false);
        assert_rejected(&rebuilt_oversize, "rebuilt upstream Responses body exceeds");
    }

    #[test]
    fn attacker_controlled_request_fields_never_enter_diagnostics() {
        let hostile = format!("secret{}", "🧨".repeat(1_024));
        let mut request = json!({"model": TEST_MODEL, "input": "hi", "store": true});
        request[&hostile] = JsonValue::Null;
        let error = match create(
            responses_contract().unwrap(),
            &serde_json::to_vec(&request).unwrap(),
        ) {
            Ok(_) => panic!("stored request accepted"),
            Err(error) => error,
        };
        assert!(!assert_bounded_projector_failure(error).contains("secret"));
    }

    #[test]
    fn projection_is_independent_of_sse_chunk_boundaries() {
        let bytes = sse(&base_events());
        let split = [&bytes[..17], &bytes[17..103], &bytes[103..]];

        let projected = project_all(&[&bytes]).unwrap();

        assert_eq!(projected, project_all(&split).unwrap());
        assert_eq!(projected.len(), 3);
        assert!(matches!(projected[0], ProjectedFetch::Event(_)));
        assert!(matches!(projected[1], ProjectedFetch::Event(_)));
        assert!(matches!(projected[2], ProjectedFetch::Terminal(_)));
    }

    #[test]
    fn projection_ignores_what_the_result_does_not_depend_on() {
        let expected = project_events(&base_events()).unwrap();
        let unknown_event = {
            let mut events = base_events();
            events.insert(
                1,
                json!({"type": "response.metadata", "metadata": {"x": 1}}),
            );
            events
        };
        let unknown_field = {
            let mut events = base_events();
            for event in &mut events {
                event["safety_buffering"] = json!(false);
            }
            events[0]["response"]["input_transformations"] = json!([]);
            events[8]["response"]["usage"]["output_tokens_details"] =
                json!({"reasoning_tokens": 0});
            events
        };
        let missing_optional_field = {
            let mut events = base_events();
            for event in &mut events {
                let event = event.as_object_mut().unwrap();
                event.remove("item_id");
                event.remove("content_index");
            }
            for index in [0, 8] {
                let response = events[index]["response"].as_object_mut().unwrap();
                for field in ["id", "object", "model", "output"] {
                    response.remove(field);
                }
            }
            events[1]["item"].as_object_mut().unwrap().remove("id");
            events[7]["item"].as_object_mut().unwrap().remove("id");
            events
        };
        for (label, events) in [
            ("unknown event", unknown_event),
            ("unknown field", unknown_field),
            ("missing optional field", missing_optional_field),
        ] {
            let projected =
                project_events(&events).unwrap_or_else(|error| panic!("{label}: {error}"));
            assert_eq!(projected, expected, "{label}");
        }
    }

    #[test]
    fn projection_fails_unless_the_stream_reaches_a_terminal_with_usage() {
        // Vendor failure text never reaches the diagnostic.
        let hostile = format!("secret\n{}", "🧨".repeat(1_024));
        let no_terminal = {
            let mut events = base_events();
            events.pop();
            events
        };
        let failed = {
            let mut events = base_events();
            let terminal = events.last_mut().unwrap();
            terminal["type"] = json!("response.failed");
            terminal["response"]["error"] = json!({"message": hostile});
            events
        };
        let error = {
            let mut events = base_events();
            *events.last_mut().unwrap() = json!({"type": "error", "message": hostile});
            events
        };
        let missing_usage = {
            let mut events = base_events();
            events[8]["response"]
                .as_object_mut()
                .unwrap()
                .remove("usage");
            events
        };
        let missing_output_tokens = {
            let mut events = base_events();
            events[8]["response"]["usage"]
                .as_object_mut()
                .unwrap()
                .remove("output_tokens");
            events
        };
        let continued = {
            let mut events = base_events();
            events.push(events[8].clone());
            events
        };
        for (label, events, expected) in [
            ("no terminal", no_terminal, "ended without a terminal"),
            ("failed terminal", failed, "upstream Responses failure"),
            ("error event", error, "upstream Responses failure"),
            (
                "incomplete for an unknown reason",
                incomplete(base_events(), &hostile),
                "unknown reason",
            ),
            ("missing usage", missing_usage, "no output token usage"),
            (
                "missing output tokens",
                missing_output_tokens,
                "no output token usage",
            ),
            (
                "terminal repeated",
                continued,
                "continued after its terminal",
            ),
        ] {
            let error = assert_bounded_projector_failure(project_events(&events).unwrap_err());
            assert!(error.contains(expected), "{label}: {error}");
            assert!(!error.contains("secret"), "{label}: {error}");
        }
    }

    #[test]
    fn a_content_filtered_response_keeps_its_usage() {
        let projected = project_events(&incomplete(base_events(), "content_filter")).unwrap();
        let Some(ProjectedFetch::Terminal(terminal)) = projected.last() else {
            panic!("terminal")
        };
        assert!(matches!(
            hellas_rpc::fetch::decode_fetch_terminal_payload(terminal).unwrap(),
            hellas_rpc::fetch::FetchTerminalPayload::Finished {
                stop_reason: StopReason::ContentFilter,
                usage: Some(Usage {
                    input_tokens: Some(1),
                    ..
                }),
                ..
            }
        ));
    }

    #[test]
    fn incomplete_at_the_output_cap_keeps_usage_over_the_requested_bound() {
        let mut events = incomplete(base_events(), "max_output_tokens");
        events[8]["response"]["usage"]["output_tokens"] = json!(9);
        let projected = project_events(&events).unwrap();
        let ProjectedFetch::Terminal(bytes) = projected.last().unwrap() else {
            panic!("terminal");
        };
        let hellas_rpc::fetch::FetchTerminalPayload::Finished {
            stop_reason, usage, ..
        } = hellas_rpc::fetch::decode_fetch_terminal_payload(bytes).unwrap();
        assert_eq!(stop_reason, StopReason::MaxOutputTokens);
        assert_eq!(usage.unwrap().output_tokens, Some(9));
    }

    #[test]
    fn reasoning_and_function_calls_are_projected() {
        let reasoning = |text: &str| {
            json!({"type": "reasoning", "id": "reason_1", "status": "completed",
                "summary": [{"type": "summary_text", "text": text}]})
        };
        let function = |arguments: &str| {
            json!({"type": "function_call", "id": "item_call_1", "call_id": "call_1",
                "name": "lookup", "arguments": arguments, "status": "completed"})
        };
        let events = vec![
            json!({"type":"response.created","response":{"id":"resp_1","status":"in_progress","model":TEST_MODEL,"output":[]}}),
            json!({"type":"response.output_item.added","output_index":0,"item":reasoning("")}),
            json!({"type":"response.reasoning_summary_text.delta","item_id":"reason_1","output_index":0,"summary_index":0,"delta":"think"}),
            json!({"type":"response.output_item.done","output_index":0,"item":reasoning("think")}),
            json!({"type":"response.output_item.added","output_index":1,"item":function("")}),
            json!({"type":"response.function_call_arguments.delta","item_id":"item_call_1","output_index":1,"delta":"{\"x\":"}),
            json!({"type":"response.function_call_arguments.delta","item_id":"item_call_1","output_index":1,"delta":"1}"}),
            json!({"type":"response.function_call_arguments.done","item_id":"item_call_1","output_index":1,"arguments":"{\"x\":1}"}),
            json!({"type":"response.output_item.done","output_index":1,"item":function("{\"x\":1}")}),
            json!({"type":"response.completed","response":{"id":"resp_1","status":"completed","usage":{"input_tokens":1,"output_tokens":2,"total_tokens":3}}}),
        ];

        let projected = project_events(&events).unwrap();
        let decoded: Vec<OutputEvent> = projected[..projected.len() - 1]
            .iter()
            .map(|event| {
                let ProjectedFetch::Event(bytes) = event else {
                    panic!("event before terminal");
                };
                hellas_rpc::fetch::decode_fetch_event_payload(bytes).unwrap()
            })
            .collect();
        assert_eq!(
            decoded,
            vec![
                OutputEvent::TextDelta {
                    index: 0,
                    delta: "think".into(),
                    channel: TextChannel::Reasoning,
                },
                OutputEvent::ToolCallStart(ToolCallStart {
                    index: 0,
                    id: Some("call_1".into()),
                    name: "lookup".into(),
                }),
                OutputEvent::ToolCallArgumentsDelta(ToolCallArgumentsDelta {
                    index: 0,
                    delta: "{\"x\":".into(),
                }),
                OutputEvent::ToolCallArgumentsDelta(ToolCallArgumentsDelta {
                    index: 0,
                    delta: "1}".into(),
                }),
                OutputEvent::ToolCallEnd(ToolCallEnd {
                    index: 0,
                    arguments: json!({"x": 1}),
                }),
            ]
        );
    }

    #[test]
    fn preserves_function_call_namespace_in_the_projected_stream() {
        use crate::{RawRequest, RenderContext, WireAdaptor};

        let item = |arguments: &str| {
            json!({
                "type":"function_call", "call_id":"call_1", "name":"spawn_agent",
                "namespace":"collaboration", "arguments":arguments,
            })
        };
        for terminal_only_namespace in [false, true] {
            let mut added = item("");
            if terminal_only_namespace {
                added.as_object_mut().unwrap().remove("namespace");
            }
            let mut events = vec![
                json!({"type":"response.output_item.added","output_index":0,"item":added}),
                json!({"type":"response.function_call_arguments.delta","output_index":0,"delta":"{}"}),
            ];
            let arguments = if terminal_only_namespace {
                "{}"
            } else {
                let arguments = r#"{"ok":true}"#;
                events.push(json!({"type":"response.function_call_arguments.done","output_index":0,"arguments":arguments}));
                arguments
            };
            let mut done_item = item("");
            let status = if terminal_only_namespace {
                done_item["status"] = json!("incomplete");
                "incomplete"
            } else {
                "completed"
            };
            events.extend([
                json!({"type":"response.output_item.done","output_index":0,"item":done_item}),
                json!({"type":"response.completed","response":{"usage":{"input_tokens":1,"output_tokens":2}}}),
            ]);
            let legacy = project_events(&events).unwrap();
            let ProjectedFetch::Event(legacy_first) = &legacy[0] else {
                panic!("legacy function call start event");
            };
            assert!(matches!(
                hellas_rpc::fetch::decode_fetch_event_payload(legacy_first).unwrap(),
                OutputEvent::ToolCallStart(ToolCallStart { name, .. }) if name == "spawn_agent"
            ));
            let mut projector = ResponsesProjector::with_function_call_namespaces();
            let mut projected = projector.project(&sse(&events)).unwrap();
            projected.extend(projector.finish().unwrap());
            let adaptor = super::super::OpenAiResponsesAdaptor;
            let request = adaptor
                .parse(RawRequest::from_value(json!({"model":TEST_MODEL,"input":"hi"})).unwrap())
                .unwrap();
            let mut state = adaptor.initial_state(&request, RenderContext::new("r1", "m1", 0));
            let mut rendered = adaptor.render_stream_start(&request, &mut state).unwrap();
            for event in projected {
                let decoded = match event {
                    ProjectedFetch::Event(bytes) => {
                        hellas_rpc::fetch::decode_fetch_event_payload(&bytes).unwrap()
                    }
                    ProjectedFetch::Terminal(bytes) => {
                        hellas_rpc::fetch::decode_fetch_terminal_payload(&bytes)
                            .unwrap()
                            .to_output_event()
                    }
                };
                rendered.extend(
                    adaptor
                        .render_stream_event(&request, &mut state, decoded)
                        .unwrap(),
                );
            }
            let sent: Vec<_> = rendered
                .into_iter()
                .filter_map(|event| match event.data {
                    WireEventData::Json(value) => Some(value),
                    _ => None,
                })
                .collect();
            let done = sent
                .iter()
                .filter(|event| event["type"] == "response.output_item.done")
                .collect::<Vec<_>>();
            assert_eq!(done.len(), 1);
            assert_eq!(done[0]["item"]["name"], "spawn_agent");
            assert_eq!(done[0]["item"]["namespace"], "collaboration");
            assert_eq!(done[0]["item"]["arguments"], arguments);
            assert_eq!(done[0]["item"]["status"], status);
            assert!(sent.iter().any(|event| event["type"]
                == "response.function_call_arguments.delta"
                && event["item_id"] == "call_1"));
            assert_eq!(
                sent.last().unwrap()["response"]["output"][0]["namespace"],
                "collaboration"
            );
            let stream_types: Vec<_> = sent
                .iter()
                .map(|event| event["type"].as_str().unwrap())
                .collect();
            assert_eq!(
                stream_types
                    .iter()
                    .filter(|&&name| name == "response.output_item.added")
                    .count(),
                1
            );
            let arguments_done: Vec<_> = sent
                .iter()
                .enumerate()
                .filter(|(_, event)| event["type"] == "response.function_call_arguments.done")
                .collect();
            assert_eq!(arguments_done.len(), 1);
            assert_eq!(arguments_done[0].1["arguments"], arguments);
            assert_eq!(
                stream_types[arguments_done[0].0 + 1],
                "response.output_item.done"
            );
        }
    }

    #[test]
    fn factory_has_one_exact_execution_environment() {
        assert_eq!(
            OpenAiResponsesAdaptorFactory::new()
                .unwrap()
                .execution_environment(),
            responses_contract().unwrap().manifest_id()
        );
    }

    #[test]
    fn factory_builds_a_strict_session_for_a_basic_request() {
        let session = OpenAiResponsesAdaptorFactory::new()
            .unwrap()
            .create(&basic_request())
            .unwrap();
        let body: JsonValue =
            serde_json::from_slice(session.provider_request.body.as_bytes()).unwrap();
        assert_eq!(body["stream"], true);
        assert_eq!(body["store"], false);
    }
}
