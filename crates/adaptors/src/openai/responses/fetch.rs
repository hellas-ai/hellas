//! Sealed OpenAI Responses Fetch: the strict v0.0.3 request lens, the
//! upstream SSE projector and the contract that names them.

use crate::{
    OutputEvent, SseDecoder, StopReason, TextChannel, ToolCallArgumentsDelta, ToolCallEnd,
    ToolCallStart, Usage, WireEventData, WireStreamEvent,
};
use hellas_executor::{
    FetchAdaptorError, FetchAdaptorFactory, FetchAdaptorSession, FetchCall, FetchProjector,
    FetchRequestView, PreparedFetchRequest, ProjectedFetch,
};
use hellas_rpc::fetch::{
    MAX_FETCH_REQUEST_BODY_BYTES, encode_fetch_event_payload, encode_fetch_terminal_payload,
};
use hellas_rpc::protocol::value::CanonicalDecodeError;
use hellas_rpc::{ContentId, FetchContract, FetchEgress, FetchSchema, JsonBytes};
use serde::{Deserialize, Serialize};
use serde_json::{Number as JsonNumber, Value as JsonValue};
use std::collections::{BTreeMap, BTreeSet};

pub const OPENAI_RESPONSES_ENDPOINT: &str = "https://api.openai.com/v1/responses";

/// Exact request builder, driver, projector and egress implemented by this adapter.
pub fn responses_contract() -> Result<FetchContract, CanonicalDecodeError> {
    FetchContract::new(
        "openai-responses-0.0.3",
        FetchSchema::StatelessResponsesV1,
        "openai-responses-driver-0.0.2",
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
            max_output_units: prepared.max_output_tokens.map(u64::from),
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
    max_output_tokens: Option<u32>,
}

/// Strictly decodes the signed v0.0.3 request into closed typed shapes, then
/// serializes a fresh provider request. Only function arguments and JSON Schema
/// values are intentionally opaque after their enclosing shape is accepted.
fn prepare_streaming_request(
    request: &FetchCall,
) -> Result<PreparedResponsesRequest, FetchAdaptorError> {
    let body = request.body.as_bytes();
    if body.len() > MAX_FETCH_REQUEST_BODY_BYTES {
        return Err(fetch_failed(
            "signed Fetch request body exceeds the v0.0.3 limit",
        ));
    }

    let mut trusted: TrustedResponsesRequest = serde_json::from_slice(body)
        .map_err(|_| fetch_failed("invalid v0.0.3 Responses request"))?;
    trusted.validate_and_force_transport()?;
    let model = trusted.model.clone();
    let max_output_tokens = trusted.max_output_tokens;
    let rebuilt = serde_json::to_vec(&trusted)
        .map_err(|_| fetch_failed("failed to rebuild Responses request"))?;
    if rebuilt.len() > MAX_FETCH_REQUEST_BODY_BYTES {
        return Err(fetch_failed(
            "rebuilt upstream Responses body exceeds the v0.0.3 limit",
        ));
    }

    Ok(PreparedResponsesRequest {
        body: JsonBytes::new(rebuilt),
        model,
        max_output_tokens,
    })
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustedResponsesRequest {
    model: String,
    input: TrustedInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instructions: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tools: Vec<TrustedTool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_choice: Option<TrustedToolChoice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reasoning: Option<TrustedReasoning>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<TrustedTextOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    temperature: Option<JsonNumber>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    top_p: Option<JsonNumber>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    top_logprobs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parallel_tool_calls: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    truncation: Option<TrustedTruncation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stream_options: Option<TrustedStreamOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    store: Option<bool>,
}

impl TrustedResponsesRequest {
    fn validate_and_force_transport(&mut self) -> Result<(), FetchAdaptorError> {
        if self.model.is_empty() {
            return Err(fetch_failed("Responses model must not be empty"));
        }
        if self.stream == Some(false) {
            return Err(fetch_failed(
                "v0.0.3 Fetch does not accept stream=false; upstream streaming is mandatory",
            ));
        }
        if self.store == Some(true) {
            return Err(fetch_failed(
                "v0.0.3 Fetch does not accept store=true; upstream storage is forbidden",
            ));
        }
        validate_request_input(&self.input)?;
        let mut tool_names = std::collections::BTreeSet::new();
        for tool in &self.tools {
            let TrustedTool::Function {
                name,
                parameters,
                strict,
                ..
            } = tool;
            if name.is_empty() {
                return Err(fetch_failed("function tool name must not be empty"));
            }
            if !matches!(parameters, JsonValue::Object(_) | JsonValue::Null) {
                return Err(fetch_failed(
                    "function tool parameters must be a JSON Schema object or null",
                ));
            }
            if !matches!(strict, JsonValue::Bool(_) | JsonValue::Null) {
                return Err(fetch_failed(
                    "function tool strict must be a boolean or null",
                ));
            }
            if !tool_names.insert(name.as_str()) {
                return Err(fetch_failed("duplicate function tool name"));
            }
        }
        if let Some(TrustedToolChoice::Function(TrustedFunctionToolChoice::Function { name })) =
            &self.tool_choice
            && !tool_names.contains(name.as_str())
        {
            return Err(fetch_failed("tool_choice names undeclared function"));
        }

        if self.max_output_tokens == Some(0) {
            return Err(fetch_failed("max_output_tokens must be greater than zero"));
        }
        validate_number_range(
            "temperature must be between 0 and 2",
            self.temperature.as_ref(),
            0.0,
            2.0,
        )?;
        validate_number_range(
            "top_p must be between 0 and 1",
            self.top_p.as_ref(),
            0.0,
            1.0,
        )?;
        if self.top_logprobs.is_some_and(|value| value != 0) {
            return Err(fetch_failed(
                "v0.0.3 only accepts top_logprobs=0 because logprobs are not projected",
            ));
        }
        if let Some(TrustedTextOptions {
            format: TrustedFormat::JsonSchema { name, schema, .. },
        }) = &self.text
            && (name.is_empty() || !schema.is_object())
        {
            return Err(fetch_failed(
                "json_schema format requires a non-empty name and object schema",
            ));
        }

        if self
            .stream_options
            .as_ref()
            .is_some_and(|options| options.include_obfuscation)
        {
            return Err(fetch_failed(
                "v0.0.3 Fetch does not accept stream obfuscation",
            ));
        }
        self.stream_options = Some(TrustedStreamOptions {
            include_obfuscation: false,
        });

        self.stream = Some(true);
        self.store = Some(false);
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum TrustedInput {
    Text(String),
    Items(Vec<TrustedInputItem>),
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum TrustedInputItem {
    #[serde(rename = "message")]
    Message {
        role: String,
        content: TrustedMessageContent,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<TrustedItemStatus>,
    },
    #[serde(rename = "function_call")]
    FunctionCall {
        call_id: String,
        name: String,
        arguments: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<TrustedItemStatus>,
    },
    #[serde(rename = "function_call_output")]
    FunctionCallOutput {
        call_id: String,
        output: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<TrustedItemStatus>,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TrustedItemStatus {
    InProgress,
    Completed,
    Incomplete,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum TrustedMessageContent {
    Text(String),
    Parts(Vec<TrustedTextPart>),
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum TrustedTextPart {
    #[serde(rename = "input_text")]
    Input { text: String },
    #[serde(rename = "output_text")]
    Output { text: String },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum TrustedTool {
    #[serde(rename = "function")]
    Function {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        parameters: JsonValue,
        strict: JsonValue,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum TrustedToolChoice {
    Mode(TrustedToolChoiceMode),
    Function(TrustedFunctionToolChoice),
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TrustedToolChoiceMode {
    Auto,
    None,
    Required,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum TrustedFunctionToolChoice {
    #[serde(rename = "function")]
    Function { name: String },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustedReasoning {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    effort: Option<TrustedReasoningEffort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    summary: Option<TrustedReasoningSummary>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TrustedReasoningEffort {
    None,
    Minimal,
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TrustedReasoningSummary {
    Auto,
    Concise,
    Detailed,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TrustedTruncation {
    Auto,
    Disabled,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustedTextOptions {
    format: TrustedFormat,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustedStreamOptions {
    #[serde(default)]
    include_obfuscation: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum TrustedFormat {
    #[serde(rename = "text")]
    Text,
    #[serde(rename = "json_object")]
    JsonObject,
    #[serde(rename = "json_schema")]
    JsonSchema {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        schema: JsonValue,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        strict: Option<bool>,
    },
}

fn validate_request_input(input: &TrustedInput) -> Result<(), FetchAdaptorError> {
    let TrustedInput::Items(items) = input else {
        return Ok(());
    };
    for item in items {
        match item {
            TrustedInputItem::Message { role, content, .. } => {
                if !matches!(role.as_str(), "developer" | "system" | "user" | "assistant") {
                    return Err(fetch_failed("unsupported text-message role"));
                }
                if let TrustedMessageContent::Parts(parts) = content {
                    if parts.is_empty() {
                        return Err(fetch_failed("text-message content must not be empty"));
                    }
                    if role != "assistant"
                        && parts
                            .iter()
                            .any(|part| matches!(part, TrustedTextPart::Output { .. }))
                    {
                        return Err(fetch_failed(
                            "output_text history is only valid for assistant messages",
                        ));
                    }
                }
            }
            TrustedInputItem::FunctionCall { call_id, name, .. } => {
                if call_id.is_empty() || name.is_empty() {
                    return Err(fetch_failed(
                        "function_call requires non-empty call_id and name",
                    ));
                }
            }
            TrustedInputItem::FunctionCallOutput { call_id, .. } => {
                if call_id.is_empty() {
                    return Err(fetch_failed(
                        "function_call_output requires a non-empty call_id",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_number_range(
    reason: &'static str,
    value: Option<&JsonNumber>,
    minimum: f64,
    maximum: f64,
) -> Result<(), FetchAdaptorError> {
    if value
        .and_then(JsonNumber::as_f64)
        .is_some_and(|value| (minimum..=maximum).contains(&value))
        || value.is_none()
    {
        Ok(())
    } else {
        Err(fetch_failed(reason))
    }
}

/// The Responses stream events the projector reads. The result depends only on
/// these: streamed text, function calls, output items that carry text the
/// stream did not deliver, and the terminal. Every other event type, and every
/// field not named here, is ignored, so the vendor can add events and fields
/// without breaking the stream.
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
    usage: Option<Usage>,
    incomplete_details: Option<IncompleteDetails>,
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

/// Projects an OpenAI Responses event stream into the standard output events.
/// It is strict about how the stream ends (a completed terminal, or an
/// incomplete terminal for the output cap, either with usage) and lenient
/// about everything else. Hellas checks the projected transcript against the
/// signed limits and meters the terminal usage.
#[derive(Default)]
pub struct ResponsesProjector {
    decoder: SseDecoder,
    /// Output items whose text arrived as deltas; their done item repeats it.
    streamed: BTreeSet<usize>,
    /// Function calls by output index.
    calls: BTreeMap<usize, FunctionCall>,
    terminal: Option<OutputEvent>,
}

impl ResponsesProjector {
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
                item: OutputItem::FunctionCall { call_id, name, .. },
            } => Ok(self.start_call(output_index, call_id, name)),
            StreamEvent::ItemAdded { .. } => Ok(Vec::new()),
            StreamEvent::ArgumentsDelta {
                output_index,
                delta,
            } => {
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
            StreamEvent::ItemDone { output_index, item } => {
                if matches!(item, OutputItem::Ignored) {
                    tracing::debug!(
                        item_type = value.pointer("/item/type").and_then(JsonValue::as_str),
                        "ignoring unknown Responses output item"
                    );
                }
                Ok(self.item_done(output_index, item))
            }
            StreamEvent::Completed { response } => {
                let stop_reason = if self.calls.is_empty() {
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
                if reason != Some("max_output_tokens") {
                    return Err(fetch_failed(
                        "Responses stream is incomplete for a reason other than the output cap",
                    ));
                }
                self.finish_with(response, StopReason::MaxOutputTokens)
            }
            StreamEvent::Failed {} | StreamEvent::Error {} => {
                Err(fetch_failed("upstream Responses failure"))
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
    fn trusted_request_is_fresh_built_and_forces_transport_flags() {
        let raw = br#"{
            "model":"gpt-5.5-codex",
            "input":[
                {"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]},
                {"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{\"q\":\"x\"}","id":"fc_1","status":"completed"},
                {"type":"function_call_output","call_id":"call_1","output":"ok","status":"completed"}
            ],
            "tools":[{"type":"function","name":"lookup","description":"Lookup","parameters":{"type":"object"},"strict":true}],
            "tool_choice":{"type":"function","name":"lookup"},
            "reasoning":{"effort":"low","summary":"auto"},
            "text":{"format":{"type":"json_schema","name":"answer","schema":{"type":"object","additionalProperties":false},"strict":true}},
            "max_output_tokens":8
        }"#;
        let session = create(responses_contract().unwrap(), raw).unwrap();
        let rebuilt: JsonValue =
            serde_json::from_slice(session.provider_request.body.as_bytes()).unwrap();

        assert_ne!(session.provider_request.body.as_bytes(), raw);
        assert_eq!(rebuilt["stream"], true);
        assert_eq!(rebuilt["store"], false);
        assert_eq!(rebuilt["text"]["format"]["type"], "json_schema");
        assert_eq!(rebuilt["tools"][0]["parameters"], json!({"type": "object"}));
        assert_eq!(rebuilt["input"][1]["arguments"], json!("{\"q\":\"x\"}"));
    }

    #[test]
    fn request_rejects_unknown_fields_at_every_nested_seam() {
        let rejected = [
            br#"{"model":"m","input":"hi","metadata":{"trace":"x"}}"#.as_slice(),
            br#"{"model":"m","input":[{"type":"message","role":"user","content":"hi","surprise":1}]}"#.as_slice(),
            br#"{"model":"m","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi","surprise":1}]}]}"#.as_slice(),
            br#"{"model":"m","input":[{"type":"function_call","call_id":"c","name":"f","arguments":"{}","surprise":1}]}"#.as_slice(),
            br#"{"model":"m","input":[{"type":"function_call_output","call_id":"c","output":"ok","surprise":1}]}"#.as_slice(),
            br#"{"model":"m","input":"hi","tools":[{"type":"function","name":"f","parameters":{},"strict":true,"surprise":1}]}"#.as_slice(),
            br#"{"model":"m","input":"hi","tools":[{"type":"function","name":"f","parameters":{},"strict":true}],"tool_choice":{"type":"function","name":"f","surprise":1}}"#.as_slice(),
            br#"{"model":"m","input":"hi","reasoning":{"effort":"low","surprise":"raw"}}"#.as_slice(),
            br#"{"model":"m","input":"hi","text":{"format":{"type":"text"},"surprise":1}}"#.as_slice(),
            br#"{"model":"m","input":"hi","text":{"format":{"type":"json_schema","name":"x","schema":{},"surprise":1}}}"#.as_slice(),
        ];
        for body in rejected {
            assert_rejected(body, "invalid v0.0.3 Responses request");
        }
    }

    #[test]
    fn request_rejects_raw_metadata_reasoning_and_format_variants() {
        let rejected = [
            (
                br#"{"model":"m","input":"hi","metadata":null}"#.as_slice(),
                "invalid v0.0.3 Responses request",
            ),
            (
                br#"{"model":"m","input":"hi","reasoning":"raw"}"#.as_slice(),
                "invalid v0.0.3 Responses request",
            ),
            (
                br#"{"model":"m","input":"hi","response_format":{"type":"text"}}"#.as_slice(),
                "invalid v0.0.3 Responses request",
            ),
            (
                br#"{"model":"m","input":"hi","text":{"format":{"type":"grammar","grammar":"x"}}}"#
                    .as_slice(),
                "invalid v0.0.3 Responses request",
            ),
            (
                br#"{"model":"m","input":"hi","tools":[{"type":"web_search"}]}"#.as_slice(),
                "invalid v0.0.3 Responses request",
            ),
        ];
        for (body, expected) in rejected {
            assert_rejected(body, expected);
        }
    }

    #[test]
    fn request_enforces_closed_values_and_opaque_object_boundaries() {
        let rejected = [
            br#"{"model":"m","input":[{"type":"function_call","call_id":"c","name":"f","arguments":{}}]}"#.as_slice(),
            br#"{"model":"m","input":[{"type":"message","role":"user","content":[{"type":"output_text","text":"x"}]}]}"#.as_slice(),
            br#"{"model":"m","input":[{"type":"message","role":"user","content":[{"type":"text","text":"x"}]}]}"#.as_slice(),
            br#"{"model":"m","input":"hi","reasoning":{"effort":"future"}}"#.as_slice(),
            br#"{"model":"m","input":"hi","reasoning":{"summary":"raw"}}"#.as_slice(),
            br#"{"model":"m","input":"hi","truncation":"future"}"#.as_slice(),
            br#"{"model":"m","input":"hi","temperature":2.1}"#.as_slice(),
            br#"{"model":"m","input":"hi","top_p":1.1}"#.as_slice(),
            br#"{"model":"m","input":"hi","top_logprobs":21}"#.as_slice(),
            br#"{"model":"m","input":"hi","max_output_tokens":0}"#.as_slice(),
            br#"{"model":"m","input":"hi","text":{"format":{"type":"json_schema","name":"x","schema":"raw"}}}"#.as_slice(),
        ];
        for body in rejected {
            assert_rejected(body, "");
        }
    }

    #[test]
    fn openai_forces_unobfuscated_streams_and_rejects_obfuscation() {
        let session = create(
            responses_contract().unwrap(),
            br#"{"model":"m","input":"hi"}"#,
        )
        .unwrap();
        let rebuilt: JsonValue =
            serde_json::from_slice(session.provider_request.body.as_bytes()).unwrap();
        assert_eq!(rebuilt["stream_options"]["include_obfuscation"], false);

        let body = br#"{"model":"m","input":"hi","stream_options":{"include_obfuscation":true}}"#;
        let Err(error) = create(responses_contract().unwrap(), body) else {
            panic!("stream obfuscation was accepted");
        };
        assert!(error.to_string().contains("stream obfuscation"));
    }

    #[test]
    fn request_rejects_contradictory_storage_or_streaming() {
        assert_rejected(br#"{"model":"m","input":"hi","store":true}"#, "store=true");
        assert_rejected(
            br#"{"model":"m","input":"hi","stream":false}"#,
            "stream=false",
        );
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
        let mut request = json!({"model": TEST_MODEL, "input": "hi"});
        request[&hostile] = JsonValue::Null;
        let error = match create(
            responses_contract().unwrap(),
            &serde_json::to_vec(&request).unwrap(),
        ) {
            Ok(_) => panic!("unknown request field accepted"),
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
        let unknown_item = {
            let mut events = base_events();
            let item = json!({"type": "web_search_call", "id": "ws_1", "status": "completed"});
            events.insert(
                1,
                json!({"type": "response.output_item.added", "output_index": 1, "item": item}),
            );
            events.insert(
                2,
                json!({"type": "response.output_item.done", "output_index": 1, "item": item}),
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
            ("unknown item", unknown_item),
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
                "incomplete for another reason",
                incomplete(base_events(), &hostile),
                "other than the output cap",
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
