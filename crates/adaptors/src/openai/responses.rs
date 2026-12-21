pub mod decoder;
pub(crate) mod seller;

use serde::Deserialize;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use super::{collected_logprobs, logprobs_json, project_response_format};

use crate::{
    AdaptorError, AdaptorResult, CanonicalExecution, ContentPart, ExecutionRequest,
    ExecutionResult, Input, InputItem, Message, ModelRef, OutputEvent, OutputItem, ProviderItem,
    RawRequest, ReasoningItem, ReasoningOptions, RenderContext, StopReason, StructuredDelta,
    TextChannel, ToolCallEnd, ToolCallStart, ToolChoice, ToolKind, ToolSpec, Usage, WireAdaptor,
    WireResponse, WireStreamEvent,
    json::{
        optional_array, optional_bool, optional_f32, optional_string, optional_u32, present,
        provenance_json, required_array, required_string,
    },
};

#[derive(Clone, Copy, Debug, Default)]
pub struct OpenAiResponsesAdaptor;

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedResponseRequest {
    pub raw: RawRequest,
    pub model: String,
    pub input: JsonValue,
    pub instructions: Option<String>,
    pub tools: Vec<JsonValue>,
    pub max_output_tokens: Option<u32>,
    pub stream: Option<bool>,
    pub sampling: ResponseSampling,
    pub tool_choice: Option<JsonValue>,
    pub response_format: Option<JsonValue>,
    pub reasoning: Option<JsonValue>,
    pub include: Vec<JsonValue>,
    pub previous_response_id: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResponseSampling {
    pub temperature: Option<f32>,
    pub top_p: Option<f32>,
    pub top_logprobs: Option<u32>,
    pub parallel_tool_calls: Option<bool>,
    pub truncation: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ResponsesStreamState {
    response_id: String,
    reasoning_id: String,
    message_id: String,
    created_at: i64,
    sequence_number: u64,
    reasoning_text: String,
    text: String,
    started: bool,
    next_output_index: usize,
    reasoning_output_index: Option<usize>,
    message_output_index: Option<usize>,
    usage: Option<Usage>,
    provenance: Option<crate::Provenance>,
    tool_calls: Vec<ResponseToolCallState>,
    /// Provider items carried whole, by output index, as last added or done.
    provider_items: Vec<(usize, JsonValue)>,
    /// Annotations on the message's output text.
    annotations: Vec<JsonValue>,
    /// Log probabilities of the message's output text.
    logprobs: Vec<crate::TokenLogprob>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResponseToolCallState {
    parser_index: usize,
    output_index: usize,
    id: String,
    name: String,
    namespace: Option<String>,
    incomplete: bool,
    arguments: String,
}

impl WireAdaptor for OpenAiResponsesAdaptor {
    type ParsedRequest = ParsedResponseRequest;
    type StreamState = ResponsesStreamState;

    fn parse(&self, raw: RawRequest) -> AdaptorResult<Self::ParsedRequest> {
        ParsedResponseRequest::parse(raw)
    }

    fn to_execution_request(
        &self,
        request: &Self::ParsedRequest,
    ) -> AdaptorResult<ExecutionRequest> {
        request.to_execution_request()
    }

    fn initial_state(
        &self,
        _request: &Self::ParsedRequest,
        context: RenderContext,
    ) -> Self::StreamState {
        ResponsesStreamState {
            reasoning_id: format!("{}_reasoning", context.response_id),
            response_id: context.response_id,
            message_id: context.message_id,
            created_at: context.created_at,
            sequence_number: 0,
            reasoning_text: String::new(),
            text: String::new(),
            started: false,
            next_output_index: 0,
            reasoning_output_index: None,
            message_output_index: None,
            usage: None,
            provenance: None,
            tool_calls: Vec::new(),
            provider_items: Vec::new(),
            annotations: Vec::new(),
            logprobs: Vec::new(),
        }
    }

    fn render_response(
        &self,
        request: &Self::ParsedRequest,
        result: ExecutionResult,
        context: RenderContext,
    ) -> AdaptorResult<WireResponse> {
        let failed = result.error.as_ref();
        let mut body = response_json(ResponseJsonParts {
            response_id: &context.response_id,
            created_at: context.created_at,
            model: &request.model,
            status: if failed.is_some() {
                "failed"
            } else {
                terminal_response_status(result.stop_reason)
            },
            output: output_items_json(
                &context.message_id,
                &result.output,
                if failed.is_some() {
                    "incomplete"
                } else {
                    terminal_item_status(result.stop_reason)
                },
            )?,
            usage: result.usage,
            metadata: request_metadata(request),
            provenance: result.provenance.as_ref(),
        });
        if let Some(error) = failed {
            body["error"] = json!({
                "code": error.code.clone().unwrap_or_else(|| "server_error".to_string()),
                "message": error.message.clone(),
            });
        } else {
            apply_terminal_details(&mut body, result.stop_reason);
        }
        Ok(WireResponse::json(200, body))
    }

    fn render_stream_start(
        &self,
        request: &Self::ParsedRequest,
        state: &mut Self::StreamState,
    ) -> AdaptorResult<Vec<WireStreamEvent>> {
        if state.started {
            return Ok(Vec::new());
        }
        state.started = true;

        let created = response_event(
            "response.created",
            response_status_payload(state, request, "queued", Vec::new(), None),
            state,
        );
        let in_progress = response_event(
            "response.in_progress",
            response_status_payload(state, request, "in_progress", Vec::new(), None),
            state,
        );

        Ok(vec![created, in_progress])
    }

    fn attest(&self, state: &mut Self::StreamState, provenance: crate::Provenance) {
        crate::execution::merge_provenance(&mut state.provenance, provenance);
    }

    /// Responses names no code for a request that fails the same way each
    /// time; `invalid_prompt` is the one clients do not retry.
    fn error_code(&self, status: u16) -> Option<String> {
        let code = match status {
            429 => "rate_limit_exceeded",
            400..=499 => "invalid_prompt",
            _ => "server_error",
        };
        Some(code.to_string())
    }

    fn render_stream_event(
        &self,
        request: &Self::ParsedRequest,
        state: &mut Self::StreamState,
        event: OutputEvent,
    ) -> AdaptorResult<Vec<WireStreamEvent>> {
        match event {
            OutputEvent::TextDelta {
                delta,
                channel: TextChannel::Output,
                ..
            } => {
                let mut events = ensure_message_item_started(state);
                let output_index = state
                    .message_output_index
                    .expect("message item is started before text deltas");
                state.text.push_str(&delta);
                events.push(response_event(
                    "response.output_text.delta",
                    json!({
                        "item_id": state.message_id,
                        "output_index": output_index,
                        "content_index": 0,
                        "delta": delta,
                    }),
                    state,
                ));
                Ok(events)
            }
            OutputEvent::TextDelta {
                delta,
                channel: TextChannel::Reasoning,
                ..
            } => Ok(render_reasoning_delta(state, delta)),
            OutputEvent::ToolCallStart(start) => render_tool_call_start(state, start),
            OutputEvent::ToolCallArgumentsDelta(delta) => {
                render_tool_call_arguments_delta(state, delta.index, delta.delta)
            }
            OutputEvent::ToolCallEnd(end) => render_tool_call_end(state, end),
            OutputEvent::StructuredOutputDelta(delta) => render_structured_delta(state, delta),
            OutputEvent::ProviderItem(item) => render_provider_item(state, item),
            OutputEvent::TextAnnotation(annotation) => Ok(render_annotation(state, annotation)),
            OutputEvent::ReasoningItem(ReasoningItem::Responses(item)) => {
                Ok(render_reasoning_item(state, item))
            }
            // Its thinking text arrived as reasoning deltas; the signed block
            // itself only a Messages client can send back.
            OutputEvent::ReasoningItem(ReasoningItem::Messages(_)) => Ok(Vec::new()),
            OutputEvent::Logprobs(tokens) => {
                state.logprobs.extend(tokens);
                Ok(Vec::new())
            }
            OutputEvent::AudioDelta(_) => Err(AdaptorError::invalid_response(
                "audio requires Chat Completions",
            )),
            OutputEvent::Adaptor(_) => Err(AdaptorError::unsupported(
                "OpenAI Responses cannot render another adaptor's signed events",
            )),
            OutputEvent::Usage(usage) => {
                state.usage = Some(usage);
                Ok(Vec::new())
            }
            OutputEvent::Provenance(provenance) => {
                self.attest(state, provenance.into());
                Ok(Vec::new())
            }
            OutputEvent::Error { message, code } => {
                let mut events = finish_open_items(state, "incomplete");
                let mut response = response_json(ResponseJsonParts {
                    response_id: &state.response_id,
                    created_at: state.created_at,
                    model: &request.model,
                    status: "failed",
                    output: completed_output_items(state, "incomplete"),
                    usage: state.usage,
                    metadata: request_metadata(request),
                    provenance: state.provenance.as_ref(),
                });
                response["error"] = json!({
                    "code": code.unwrap_or_else(|| "server_error".to_string()),
                    "message": message,
                });
                events.push(response_event(
                    "response.failed",
                    json!({
                        "response": response,
                    }),
                    state,
                ));
                Ok(events)
            }
            OutputEvent::Finished { usage, stop_reason } => {
                if let Some(usage) = usage {
                    state.usage = Some(usage);
                }
                let item_status = terminal_item_status(stop_reason);
                let mut events = finish_open_items(state, item_status);
                let output = completed_output_items(state, item_status);
                let mut response = response_json(ResponseJsonParts {
                    response_id: &state.response_id,
                    created_at: state.created_at,
                    model: &request.model,
                    status: terminal_response_status(stop_reason),
                    output,
                    usage: state.usage,
                    metadata: request_metadata(request),
                    provenance: state.provenance.as_ref(),
                });
                apply_terminal_details(&mut response, stop_reason);
                let completed = response_event(
                    terminal_response_event(stop_reason),
                    json!({
                        "response": response,
                    }),
                    state,
                );
                events.push(completed);
                Ok(events)
            }
        }
    }

    fn render_error(&self, status: u16, message: String) -> WireResponse {
        super::render_error(status, message)
    }
}

impl ParsedResponseRequest {
    fn parse(raw: RawRequest) -> AdaptorResult<Self> {
        let object = raw.value().as_object().ok_or_else(|| {
            AdaptorError::invalid_request("Responses request must be a JSON object")
        })?;

        let model = required_string(object, "model")?;
        let input = object
            .get("input")
            .cloned()
            .ok_or_else(|| AdaptorError::invalid_request("Responses request missing `input`"))?;
        let instructions = optional_string(object, "instructions")?;
        let tools = optional_array(object, "tools")?.unwrap_or_default();
        let max_output_tokens = optional_u32(object, "max_output_tokens")?;
        let stream = optional_bool(object, "stream")?;
        let sampling = ResponseSampling {
            temperature: optional_f32(object, "temperature")?,
            top_p: optional_f32(object, "top_p")?,
            top_logprobs: optional_u32(object, "top_logprobs")?,
            parallel_tool_calls: optional_bool(object, "parallel_tool_calls")?,
            truncation: optional_string(object, "truncation")?,
        };
        let tool_choice = present(object, "tool_choice").cloned();
        let response_format = response_format_value(object);
        let reasoning = present(object, "reasoning").cloned();
        let include = optional_array(object, "include")?.unwrap_or_default();
        let previous_response_id = optional_string(object, "previous_response_id")?;

        Ok(Self {
            raw,
            model,
            input,
            instructions,
            tools,
            max_output_tokens,
            stream,
            sampling,
            tool_choice,
            response_format,
            reasoning,
            include,
            previous_response_id,
        })
    }

    fn to_execution_request(&self) -> AdaptorResult<ExecutionRequest> {
        let mut canonical = CanonicalExecution::new(
            ModelRef::new(self.model.clone()),
            project_input(&self.input)?,
        );

        if let Some(instructions) = &self.instructions {
            canonical.instructions = Some(instructions.clone());
        }
        if let Some(max_output_tokens) = self.max_output_tokens {
            canonical.sampling.max_output_tokens = Some(max_output_tokens);
        }
        if let Some(temperature) = self.sampling.temperature {
            canonical.sampling.temperature = Some(temperature);
        }
        if let Some(top_p) = self.sampling.top_p {
            canonical.sampling.top_p = Some(top_p);
        }
        if let Some(top_logprobs) = self.sampling.top_logprobs {
            canonical.sampling.top_logprobs = Some(top_logprobs);
        }
        if let Some(parallel_tool_calls) = self.sampling.parallel_tool_calls {
            canonical.sampling.parallel_tool_calls = Some(parallel_tool_calls);
        }
        if let Some(truncation) = &self.sampling.truncation {
            canonical.sampling.truncation = Some(truncation.clone());
        }

        for tool in &self.tools {
            project_tools(tool, &mut canonical.tools)?;
        }

        if let Some(tool_choice) = &self.tool_choice {
            canonical.tool_choice = project_tool_choice(tool_choice);
        }
        if let Some(response_format) = &self.response_format {
            canonical.response_format = Some(project_response_format(response_format));
        }
        if let Some(reasoning) = &self.reasoning {
            canonical.reasoning = Some(project_reasoning(reasoning)?);
        }
        let included = |name: &str| self.include.iter().any(|value| value == name);
        canonical.replayable_reasoning = included("reasoning.encrypted_content");
        canonical.sampling.logprobs = included("message.output_text.logprobs");
        if let Some(previous_response_id) = &self.previous_response_id {
            canonical.previous_response_id = Some(previous_response_id.clone());
        }
        let object = self.raw.value();
        canonical.cache_key = super::text_field(object, "/prompt_cache_key")?;
        canonical.sampling.verbosity = super::text_field(object, "/text/verbosity")?;

        Ok(ExecutionRequest::new(canonical))
    }
}

/// `effort` and `summary` (or its older name, `generate_summary`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponsesReasoning {
    effort: Option<crate::ReasoningEffort>,
    #[serde(alias = "generate_summary")]
    summary: Option<crate::ReasoningSummary>,
}

fn project_reasoning(value: &JsonValue) -> AdaptorResult<ReasoningOptions> {
    let reasoning = ResponsesReasoning::deserialize(value)
        .map_err(|err| AdaptorError::invalid_request(format!("`reasoning`: {err}")))?;
    Ok(ReasoningOptions {
        effort: reasoning.effort,
        budget_tokens: None,
        summary: reasoning.summary,
    })
}

fn response_format_value(object: &JsonMap<String, JsonValue>) -> Option<JsonValue> {
    present(object, "text")
        .and_then(JsonValue::as_object)
        .and_then(|text| present(text, "format"))
        .or_else(|| present(object, "response_format"))
        .cloned()
}

fn project_input(value: &JsonValue) -> AdaptorResult<Input> {
    match value {
        // The Responses contract defines string input as a user-role text
        // input, so it must reach the same chat template as the array form.
        JsonValue::String(text) => Ok(Input::Items(vec![InputItem::Message(Message::text(
            "user",
            text.clone(),
        ))])),
        JsonValue::Array(items) => Ok(Input::Items(
            items
                .iter()
                .map(project_input_item)
                .collect::<AdaptorResult<Vec<_>>>()?,
        )),
        _ => Err(AdaptorError::invalid_request(
            "`input` must be a string or array",
        )),
    }
}

fn project_input_item(value: &JsonValue) -> AdaptorResult<InputItem> {
    let Some(object) = value.as_object() else {
        return Ok(InputItem::Raw(value.clone()));
    };
    let item_type = object
        .get("type")
        .and_then(JsonValue::as_str)
        .unwrap_or("message");
    match item_type {
        "message" => {
            let role = required_string(object, "role")?;
            let content = object
                .get("content")
                .ok_or_else(|| AdaptorError::invalid_request("message item missing `content`"))?;
            Ok(InputItem::Message(Message {
                role,
                content: project_content(content)?,
                name: optional_string(object, "name")?,
                tool_calls: Vec::new(),
            }))
        }
        "function_call_output" => Ok(InputItem::ToolResult {
            call_id: required_string(object, "call_id")?,
            output: vec![ContentPart::Text {
                text: required_string(object, "output")?,
                cache: None,
            }],
        }),
        "function_call" => Ok(InputItem::ToolCall {
            id: required_string(object, "call_id").or_else(|_| required_string(object, "id"))?,
            name: required_string(object, "name")?,
            namespace: optional_string(object, "namespace")?,
            arguments: object.get("arguments").cloned().unwrap_or(JsonValue::Null),
        }),
        "reasoning" => Ok(InputItem::Reasoning(ReasoningItem::Responses(
            value.clone(),
        ))),
        _ => Ok(InputItem::Raw(value.clone())),
    }
}

pub(super) fn project_content(value: &JsonValue) -> AdaptorResult<Vec<ContentPart>> {
    match value {
        JsonValue::String(text) => Ok(vec![ContentPart::Text {
            text: text.clone(),
            cache: None,
        }]),
        JsonValue::Array(parts) => parts.iter().map(project_content_part).collect(),
        _ => Ok(vec![ContentPart::Json(value.clone())]),
    }
}

pub(super) fn project_content_part(value: &JsonValue) -> AdaptorResult<ContentPart> {
    let Some(object) = value.as_object() else {
        return Ok(ContentPart::Json(value.clone()));
    };
    match object.get("type").and_then(JsonValue::as_str) {
        Some("input_text" | "output_text" | "text") => Ok(ContentPart::Text {
            text: required_string(object, "text")?,
            cache: crate::CacheBreakpoint::of(object),
        }),
        Some("input_image" | "image_url") => Ok(ContentPart::Image {
            uri: image_url(object),
            media_type: None,
            data: None,
        }),
        Some("input_file" | "file") => Ok(ContentPart::File {
            file_id: optional_string(object, "file_id")?,
            filename: optional_string(object, "filename")?,
            data: optional_string(object, "file_data")?
                .or_else(|| optional_string(object, "data").ok().flatten()),
        }),
        _ => Ok(ContentPart::Json(value.clone())),
    }
}

fn image_url(object: &JsonMap<String, JsonValue>) -> Option<String> {
    object
        .get("image_url")
        .and_then(|value| {
            value.as_str().map(ToString::to_string).or_else(|| {
                value
                    .get("url")
                    .and_then(JsonValue::as_str)
                    .map(ToString::to_string)
            })
        })
        .or_else(|| {
            object
                .get("url")
                .and_then(JsonValue::as_str)
                .map(ToString::to_string)
        })
}

/// A `namespace` groups tools; each tool inside it names the namespace.
fn project_tools(value: &JsonValue, tools: &mut Vec<ToolSpec>) -> AdaptorResult<()> {
    let object = value
        .as_object()
        .ok_or_else(|| AdaptorError::invalid_request("tool must be a JSON object"))?;
    if object.get("type").and_then(JsonValue::as_str) != Some("namespace") {
        tools.push(project_tool(value, None)?);
        return Ok(());
    }
    let namespace = crate::ToolNamespace {
        name: required_string(object, "name")?,
        description: optional_string(object, "description")?,
    };
    for tool in required_array(object, "tools")? {
        if tool.get("type").and_then(JsonValue::as_str) == Some("namespace") {
            return Err(AdaptorError::invalid_request("namespaces do not nest"));
        }
        tools.push(project_tool(&tool, Some(namespace.clone()))?);
    }
    Ok(())
}

fn project_tool(
    value: &JsonValue,
    namespace: Option<crate::ToolNamespace>,
) -> AdaptorResult<ToolSpec> {
    let object = value
        .as_object()
        .ok_or_else(|| AdaptorError::invalid_request("tool must be a JSON object"))?;
    let tool_type = required_string(object, "type")?;
    match tool_type.as_str() {
        "function" => Ok(ToolSpec {
            name: required_string(object, "name")?,
            description: optional_string(object, "description")?,
            parameters: object
                .get("parameters")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object"})),
            kind: ToolKind::Function,
            namespace,
            cache: None,
            raw: value.clone(),
        }),
        other => Ok(ToolSpec {
            name: object
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or(other)
                .to_string(),
            description: optional_string(object, "description")?,
            parameters: JsonValue::Object(object.clone()),
            kind: ToolKind::BuiltIn(other.to_string()),
            namespace,
            cache: None,
            raw: value.clone(),
        }),
    }
}

fn project_tool_choice(value: &JsonValue) -> ToolChoice {
    match value.as_str() {
        Some("auto") => ToolChoice::Auto,
        Some("none") => ToolChoice::None,
        Some("required") => ToolChoice::Required,
        _ => value
            .get("name")
            .and_then(JsonValue::as_str)
            .map(|name| ToolChoice::Tool {
                name: name.to_string(),
            })
            .unwrap_or_else(|| ToolChoice::Raw(value.clone())),
    }
}

fn output_items_json(
    message_id: &str,
    output: &[OutputItem],
    status: &str,
) -> AdaptorResult<Vec<JsonValue>> {
    let mut text = String::new();
    let mut annotations = Vec::new();
    let mut items = Vec::new();
    // A complete reasoning item already holds its summary text.
    let carried_reasoning = output
        .iter()
        .any(|item| matches!(item, OutputItem::Reasoning(ReasoningItem::Responses(_))));
    for item in output {
        match item {
            OutputItem::Text {
                text: part,
                channel: TextChannel::Output,
            } => text.push_str(part),
            OutputItem::Text {
                channel: TextChannel::Reasoning,
                ..
            } if carried_reasoning => {}
            OutputItem::Text {
                text: part,
                channel: TextChannel::Reasoning,
            } => items.push(json!({
                "id": format!("{message_id}_reasoning"),
                "type": "reasoning",
                "summary": [],
                "content": [{"type": "reasoning_text", "text": part}],
            })),
            OutputItem::ToolCall {
                id,
                name,
                namespace,
                arguments,
            } => items.push(function_call_json(
                id,
                name,
                namespace.as_deref(),
                &json_to_output_string(arguments),
                status,
            )),
            OutputItem::Reasoning(ReasoningItem::Responses(item)) => items.push(item.clone()),
            OutputItem::Reasoning(ReasoningItem::Messages(_)) => {}
            OutputItem::Logprobs(_) => {}
            OutputItem::StructuredJson(value) => text.push_str(&json_to_output_string(value)),
            OutputItem::Raw(value) => items.push(value.clone()),
            OutputItem::Audio(_) => {
                return Err(AdaptorError::invalid_response(
                    "audio requires Chat Completions",
                ));
            }
            OutputItem::Annotation(value) => annotations.push(value.clone()),
        }
    }
    if !text.is_empty() || items.is_empty() {
        items.insert(
            0,
            message_item_json(
                message_id,
                status,
                vec![output_text_json(
                    &text,
                    &annotations,
                    &collected_logprobs(output),
                )],
            ),
        );
    }
    Ok(items)
}

fn render_tool_call_start(
    state: &mut ResponsesStreamState,
    start: ToolCallStart,
) -> AdaptorResult<Vec<WireStreamEvent>> {
    let id = start
        .id
        .ok_or_else(|| AdaptorError::render("Responses tool call start requires an id"))?;
    if state
        .tool_calls
        .iter()
        .any(|call| call.parser_index == start.index)
    {
        return Err(AdaptorError::render(format!(
            "duplicate tool call start for index {}",
            start.index
        )));
    }
    let output_index = next_output_index(state);
    state.tool_calls.push(ResponseToolCallState {
        parser_index: start.index,
        output_index,
        id: id.clone(),
        name: start.name.clone(),
        namespace: None,
        incomplete: false,
        arguments: String::new(),
    });

    Ok(vec![response_event(
        "response.output_item.added",
        json!({
            "output_index": output_index,
            "item": {
                "id": id,
                "type": "function_call",
                "call_id": id,
                "name": start.name,
                "arguments": "",
                "status": "in_progress",
            },
        }),
        state,
    )])
}

fn ensure_message_item_started(state: &mut ResponsesStreamState) -> Vec<WireStreamEvent> {
    if state.message_output_index.is_some() {
        return Vec::new();
    }
    let output_index = next_output_index(state);
    state.message_output_index = Some(output_index);
    let item = message_item_json(&state.message_id, "in_progress", Vec::new());
    let part = output_text_json("", &[], &[]);
    vec![
        response_event(
            "response.output_item.added",
            json!({
                "output_index": output_index,
                "item": item,
            }),
            state,
        ),
        response_event(
            "response.content_part.added",
            json!({
                "item_id": state.message_id,
                "output_index": output_index,
                "content_index": 0,
                "part": part,
            }),
            state,
        ),
    ]
}

fn render_reasoning_delta(state: &mut ResponsesStreamState, delta: String) -> Vec<WireStreamEvent> {
    let mut events = ensure_reasoning_item_started(state);
    let output_index = state
        .reasoning_output_index
        .expect("reasoning item is started before reasoning deltas");
    state.reasoning_text.push_str(&delta);
    events.push(response_event(
        "response.reasoning_summary_text.delta",
        json!({
            "item_id": state.reasoning_id,
            "output_index": output_index,
            "summary_index": 0,
            "delta": delta,
        }),
        state,
    ));
    events
}

/// A complete reasoning item ends the reasoning streamed so far, or stands
/// alone. It keeps the vendor's own id and fields, `encrypted_content`
/// included, so the client can send it back.
fn render_reasoning_item(
    state: &mut ResponsesStreamState,
    item: JsonValue,
) -> Vec<WireStreamEvent> {
    let mut events = Vec::new();
    let output_index = match state.reasoning_output_index {
        Some(output_index) => {
            events.extend(finish_reasoning_summary(state, output_index));
            output_index
        }
        None => {
            let output_index = next_output_index(state);
            events.push(response_event(
                "response.output_item.added",
                json!({"output_index": output_index, "item": item}),
                state,
            ));
            output_index
        }
    };
    // Later reasoning starts a new item.
    state.reasoning_output_index = None;
    state.reasoning_text.clear();
    state.reasoning_id = format!("{}_reasoning_{output_index}", state.response_id);
    state.provider_items.push((output_index, item.clone()));
    events.push(response_event(
        "response.output_item.done",
        json!({"output_index": output_index, "item": item}),
        state,
    ));
    events
}

fn ensure_reasoning_item_started(state: &mut ResponsesStreamState) -> Vec<WireStreamEvent> {
    if state.reasoning_output_index.is_some() {
        return Vec::new();
    }
    let output_index = next_output_index(state);
    state.reasoning_output_index = Some(output_index);
    vec![
        response_event(
            "response.output_item.added",
            json!({
                "output_index": output_index,
                "item": reasoning_item_json(&state.reasoning_id, "in_progress", &state.reasoning_text),
            }),
            state,
        ),
        response_event(
            "response.reasoning_summary_part.added",
            json!({
                "item_id": state.reasoning_id,
                "output_index": output_index,
                "summary_index": 0,
                "part": {
                    "type": "summary_text",
                    "text": "",
                },
            }),
            state,
        ),
    ]
}

fn finish_open_items(state: &mut ResponsesStreamState, item_status: &str) -> Vec<WireStreamEvent> {
    let mut events = finish_reasoning_item(state, item_status);
    events.extend(finish_message_item(state, item_status));
    events
}

fn finish_reasoning_item(
    state: &mut ResponsesStreamState,
    item_status: &str,
) -> Vec<WireStreamEvent> {
    let Some(output_index) = state.reasoning_output_index else {
        return Vec::new();
    };
    let mut events = finish_reasoning_summary(state, output_index);
    events.push(response_event(
        "response.output_item.done",
        json!({
            "output_index": output_index,
            "item": reasoning_item_json(&state.reasoning_id, item_status, &state.reasoning_text),
        }),
        state,
    ));
    events
}

fn finish_reasoning_summary(
    state: &mut ResponsesStreamState,
    output_index: usize,
) -> Vec<WireStreamEvent> {
    vec![
        response_event(
            "response.reasoning_summary_text.done",
            json!({
                "item_id": state.reasoning_id,
                "output_index": output_index,
                "summary_index": 0,
                "text": state.reasoning_text,
            }),
            state,
        ),
        response_event(
            "response.reasoning_summary_part.done",
            json!({
                "item_id": state.reasoning_id,
                "output_index": output_index,
                "summary_index": 0,
                "part": {
                    "type": "summary_text",
                    "text": state.reasoning_text,
                },
            }),
            state,
        ),
    ]
}

fn finish_message_item(
    state: &mut ResponsesStreamState,
    item_status: &str,
) -> Vec<WireStreamEvent> {
    let Some(output_index) = state.message_output_index else {
        return Vec::new();
    };
    let completed_text = output_text_json(&state.text, &state.annotations, &state.logprobs);
    let item = message_item_json(&state.message_id, item_status, vec![completed_text.clone()]);
    vec![
        response_event(
            "response.output_text.done",
            json!({
                "item_id": state.message_id,
                "output_index": output_index,
                "content_index": 0,
                "text": state.text,
            }),
            state,
        ),
        response_event(
            "response.content_part.done",
            json!({
                "item_id": state.message_id,
                "output_index": output_index,
                "content_index": 0,
                "part": completed_text,
            }),
            state,
        ),
        response_event(
            "response.output_item.done",
            json!({
                "output_index": output_index,
                "item": item,
            }),
            state,
        ),
    ]
}

fn completed_output_items(state: &ResponsesStreamState, item_status: &str) -> Vec<JsonValue> {
    let mut items = Vec::with_capacity(state.tool_calls.len() + 2);
    if let Some(output_index) = state.reasoning_output_index {
        items.push((
            output_index,
            reasoning_item_json(&state.reasoning_id, item_status, &state.reasoning_text),
        ));
    }
    if let Some(output_index) = state.message_output_index {
        items.push((
            output_index,
            message_item_json(
                &state.message_id,
                item_status,
                vec![output_text_json(
                    &state.text,
                    &state.annotations,
                    &state.logprobs,
                )],
            ),
        ));
    }
    items.extend(state.tool_calls.iter().map(|call| {
        (
            call.output_index,
            response_tool_call_item(call, item_status),
        )
    }));
    items.extend(state.provider_items.iter().cloned());
    items.sort_by_key(|(output_index, _)| *output_index);
    items.into_iter().map(|(_, item)| item).collect()
}

fn render_tool_call_arguments_delta(
    state: &mut ResponsesStreamState,
    index: usize,
    delta: String,
) -> AdaptorResult<Vec<WireStreamEvent>> {
    let (id, output_index) = {
        let call = response_tool_call_mut(state, index)?;
        call.arguments.push_str(&delta);
        (call.id.clone(), call.output_index)
    };
    Ok(vec![response_event(
        "response.function_call_arguments.delta",
        json!({
            "item_id": id,
            "output_index": output_index,
            "delta": delta,
        }),
        state,
    )])
}

fn render_tool_call_end(
    state: &mut ResponsesStreamState,
    end: ToolCallEnd,
) -> AdaptorResult<Vec<WireStreamEvent>> {
    let (id, output_index, item, arguments) = {
        let call = response_tool_call_mut(state, end.index)?;
        if !end.arguments.is_null() {
            call.arguments = json_to_output_string(&end.arguments);
        }
        call.namespace = end.namespace;
        call.incomplete = end.incomplete;
        (
            call.id.clone(),
            call.output_index,
            response_tool_call_item(call, "completed"),
            call.arguments.clone(),
        )
    };
    Ok(vec![
        response_event(
            "response.function_call_arguments.done",
            json!({
                "item_id": id,
                "output_index": output_index,
                "arguments": arguments,
            }),
            state,
        ),
        response_event(
            "response.output_item.done",
            json!({
                "output_index": output_index,
                "item": item,
            }),
            state,
        ),
    ])
}

fn response_tool_call_mut(
    state: &mut ResponsesStreamState,
    parser_index: usize,
) -> AdaptorResult<&mut ResponseToolCallState> {
    state
        .tool_calls
        .iter_mut()
        .find(|call| call.parser_index == parser_index)
        .ok_or_else(|| AdaptorError::render(format!("unknown tool call index {parser_index}")))
}

fn response_tool_call_item(call: &ResponseToolCallState, status: &str) -> JsonValue {
    let status = if call.incomplete {
        "incomplete"
    } else {
        status
    };
    function_call_json(
        &call.id,
        &call.name,
        call.namespace.as_deref(),
        &call.arguments,
        status,
    )
}

fn function_call_json(
    id: &str,
    name: &str,
    namespace: Option<&str>,
    arguments: &str,
    status: &str,
) -> JsonValue {
    let mut item = json!({
        "id": id,
        "type": "function_call",
        "call_id": id,
        "name": name,
        "arguments": arguments,
        "status": status,
    });
    if let Some(namespace) = namespace {
        item["namespace"] = json!(namespace);
    }
    item
}

/// A provider item keeps its own id and JSON; only its output index and its
/// events' stream positions are this response's.
fn render_provider_item(
    state: &mut ResponsesStreamState,
    item: ProviderItem,
) -> AdaptorResult<Vec<WireStreamEvent>> {
    let text = |value: &JsonValue, key: &str| {
        value
            .get(key)
            .and_then(JsonValue::as_str)
            .map(str::to_owned)
    };
    let known = |state: &ResponsesStreamState, id: Option<String>| {
        id.and_then(|id| {
            state
                .provider_items
                .iter()
                .position(|(_, item)| item.get("id").and_then(JsonValue::as_str) == Some(&id))
        })
    };
    let mut events = Vec::new();
    match item {
        ProviderItem::Added(item) => {
            if known(state, text(&item, "id")).is_some() {
                return Err(AdaptorError::render("provider item added twice"));
            }
            events.push(add_provider_item(state, item));
        }
        ProviderItem::Done(item) => {
            let position = match known(state, text(&item, "id")) {
                Some(position) => position,
                None => {
                    events.push(add_provider_item(state, item.clone()));
                    state.provider_items.len() - 1
                }
            };
            state.provider_items[position].1 = item.clone();
            let output_index = state.provider_items[position].0;
            events.push(response_event(
                "response.output_item.done",
                json!({"output_index": output_index, "item": item}),
                state,
            ));
        }
        ProviderItem::Event(mut event) => {
            let position = known(state, text(&event, "item_id"))
                .ok_or_else(|| AdaptorError::render("provider event for an unknown item"))?;
            let name = text(&event, "type")
                .ok_or_else(|| AdaptorError::render("provider event without a type"))?;
            let object = event
                .as_object_mut()
                .ok_or_else(|| AdaptorError::render("provider event is not an object"))?;
            object.remove("sequence_number");
            object.insert(
                "output_index".into(),
                json!(state.provider_items[position].0),
            );
            events.push(response_event(&name, event, state));
        }
    }
    Ok(events)
}

fn add_provider_item(state: &mut ResponsesStreamState, item: JsonValue) -> WireStreamEvent {
    let output_index = next_output_index(state);
    state.provider_items.push((output_index, item.clone()));
    response_event(
        "response.output_item.added",
        json!({"output_index": output_index, "item": item}),
        state,
    )
}

fn render_annotation(
    state: &mut ResponsesStreamState,
    annotation: JsonValue,
) -> Vec<WireStreamEvent> {
    let mut events = ensure_message_item_started(state);
    let output_index = state
        .message_output_index
        .expect("message item is started before annotations");
    let annotation_index = state.annotations.len();
    state.annotations.push(annotation.clone());
    events.push(response_event(
        "response.output_text.annotation.added",
        json!({
            "item_id": state.message_id,
            "output_index": output_index,
            "content_index": 0,
            "annotation_index": annotation_index,
            "annotation": annotation,
        }),
        state,
    ));
    events
}

fn render_structured_delta(
    state: &mut ResponsesStreamState,
    delta: StructuredDelta,
) -> AdaptorResult<Vec<WireStreamEvent>> {
    let rendered = match delta {
        StructuredDelta::Text(text) => text,
        StructuredDelta::Json(value) => json_to_output_string(&value),
    };
    let mut events = ensure_message_item_started(state);
    let output_index = state
        .message_output_index
        .expect("message item is started before structured deltas");
    state.text.push_str(&rendered);
    events.push(response_event(
        "response.output_text.delta",
        json!({
            "item_id": state.message_id,
            "output_index": output_index,
            "content_index": 0,
            "delta": rendered,
        }),
        state,
    ));
    Ok(events)
}

fn response_status_payload(
    state: &ResponsesStreamState,
    request: &ParsedResponseRequest,
    status: &str,
    output: Vec<JsonValue>,
    usage: Option<Usage>,
) -> JsonValue {
    json!({
        "response": response_json(ResponseJsonParts {
            response_id: &state.response_id,
            created_at: state.created_at,
            model: &request.model,
            status,
            output,
            usage,
            metadata: request_metadata(request),
            provenance: state.provenance.as_ref(),
        }),
    })
}

struct ResponseJsonParts<'a> {
    response_id: &'a str,
    created_at: i64,
    model: &'a str,
    status: &'a str,
    output: Vec<JsonValue>,
    usage: Option<Usage>,
    metadata: Option<&'a JsonValue>,
    provenance: Option<&'a crate::Provenance>,
}

fn response_json(parts: ResponseJsonParts<'_>) -> JsonValue {
    let mut object = json!({
        "id": parts.response_id,
        "object": "response",
        "created_at": parts.created_at,
        "status": parts.status,
        "model": parts.model,
        "output": parts.output,
    });
    if let Some(usage) = parts.usage {
        object["usage"] = usage_json(usage);
    }
    if let Some(metadata) = parts.metadata {
        object["metadata"] = metadata.clone();
    }
    if let Some(provenance) = parts.provenance.and_then(provenance_json) {
        object["hellas"] = provenance;
    }
    object
}

fn request_metadata(request: &ParsedResponseRequest) -> Option<&JsonValue> {
    request.raw.value().get("metadata")
}

fn message_item_json(message_id: &str, status: &str, content: Vec<JsonValue>) -> JsonValue {
    json!({
        "id": message_id,
        "type": "message",
        "status": status,
        "role": "assistant",
        "content": content,
        "annotations": [],
    })
}

fn reasoning_item_json(reasoning_id: &str, status: &str, text: &str) -> JsonValue {
    let summary = if text.is_empty() {
        Vec::new()
    } else {
        vec![json!({
            "type": "summary_text",
            "text": text,
        })]
    };
    json!({
        "id": reasoning_id,
        "type": "reasoning",
        "status": status,
        "summary": summary,
    })
}

fn output_text_json(
    text: &str,
    annotations: &[JsonValue],
    logprobs: &[crate::TokenLogprob],
) -> JsonValue {
    let mut part = json!({
        "type": "output_text",
        "text": text,
        "annotations": annotations,
    });
    if !logprobs.is_empty() {
        part["logprobs"] = logprobs_json(logprobs);
    }
    part
}

fn terminal_item_status(stop_reason: StopReason) -> &'static str {
    match stop_reason {
        StopReason::MaxOutputTokens | StopReason::ContentFilter | StopReason::Cancelled => {
            "incomplete"
        }
        StopReason::EndOfText | StopReason::StopSequence | StopReason::ToolCall => "completed",
    }
}

fn terminal_response_status(stop_reason: StopReason) -> &'static str {
    match stop_reason {
        StopReason::MaxOutputTokens | StopReason::ContentFilter | StopReason::Cancelled => {
            "incomplete"
        }
        StopReason::EndOfText | StopReason::StopSequence | StopReason::ToolCall => "completed",
    }
}

fn terminal_response_event(stop_reason: StopReason) -> &'static str {
    match stop_reason {
        StopReason::MaxOutputTokens | StopReason::ContentFilter | StopReason::Cancelled => {
            "response.incomplete"
        }
        StopReason::EndOfText | StopReason::StopSequence | StopReason::ToolCall => {
            "response.completed"
        }
    }
}

fn apply_terminal_details(response: &mut JsonValue, stop_reason: StopReason) {
    match stop_reason {
        StopReason::MaxOutputTokens => {
            response["incomplete_details"] = json!({"reason": "max_output_tokens"});
        }
        StopReason::Cancelled => {
            response["incomplete_details"] = json!({"reason": "cancelled"});
        }
        StopReason::ContentFilter => {
            response["incomplete_details"] = json!({"reason": "content_filter"});
        }
        StopReason::EndOfText | StopReason::StopSequence | StopReason::ToolCall => {}
    }
}

fn usage_json(usage: Usage) -> JsonValue {
    let mut json = json!({
        "input_tokens": usage.input_tokens.unwrap_or(0),
        "output_tokens": usage.output_tokens.unwrap_or(0),
        "total_tokens": usage.total_tokens.unwrap_or_else(|| {
            usage.input_tokens.unwrap_or(0).saturating_add(usage.output_tokens.unwrap_or(0))
        }),
    });
    if let Some(cached) = usage.cached_input_tokens {
        json["input_tokens_details"] = json!({ "cached_tokens": cached });
    }
    json
}

fn response_event(
    name: &str,
    mut data: JsonValue,
    state: &mut ResponsesStreamState,
) -> WireStreamEvent {
    data["type"] = json!(name);
    data["sequence_number"] = json!(state.sequence_number);
    state.sequence_number = state.sequence_number.saturating_add(1);
    WireStreamEvent::json(Some(name.to_string()), data)
}

fn next_output_index(state: &mut ResponsesStreamState) -> usize {
    let current = state.next_output_index;
    state.next_output_index = state.next_output_index.saturating_add(1);
    current
}

fn json_to_output_string(value: &JsonValue) -> String {
    match value {
        JsonValue::String(value) => value.clone(),
        _ => serde_json::to_string(value).expect("serializing JSON value cannot fail"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Provenance, StopReason, WireEventData};

    fn adaptor() -> OpenAiResponsesAdaptor {
        OpenAiResponsesAdaptor
    }

    fn raw(value: JsonValue) -> RawRequest {
        RawRequest::from_value(value).unwrap()
    }

    fn event_names(events: &[WireStreamEvent]) -> Vec<&str> {
        events
            .iter()
            .enumerate()
            .map(|(sequence, event)| {
                let name = event.name.as_deref().expect("named SSE event");
                let WireEventData::Json(data) = &event.data else {
                    panic!("expected JSON event");
                };
                assert_eq!(data["type"], name);
                assert_eq!(data["sequence_number"], sequence as u64);
                name
            })
            .collect()
    }

    fn sample_request() -> ParsedResponseRequest {
        adaptor()
            .parse(raw(json!({
                "model": "gpt-4.1-mini",
                "input": [
                    {
                        "type": "message",
                        "role": "user",
                        "content": [
                            {"type": "input_text", "text": "Describe this"},
                            {"type": "input_image", "image_url": {"url": "https://example.com/a.png"}}
                        ]
                    }
                ],
                "instructions": "Be brief.",
                "tools": [
                    {
                        "type": "function",
                        "name": "lookup",
                        "description": "Look up a value",
                        "parameters": {"type": "object"}
                    }
                ],
                "tool_choice": {"type": "function", "name": "lookup"},
                "text": {
                    "format": {
                        "type": "json_schema",
                        "name": "answer",
                        "schema": {"type": "object"},
                        "strict": true
                    }
                },
                "reasoning": {"effort": "low"},
                "max_output_tokens": 64,
                "temperature": 0.2,
                "top_p": 0.9,
                "top_logprobs": 2,
                "parallel_tool_calls": true,
                "truncation": "auto",
                "previous_response_id": "resp_prev",
                "stream": true,
                "metadata": {"request_id": "r1"},
                "seed": 42
            })))
            .unwrap()
    }

    /// The event names of a live web search stream (one question, one search);
    /// the values are made up.
    #[test]
    fn a_built_in_tool_call_and_its_citations_reach_the_recipient() {
        let search = |status: &str| {
            json!({"id": "ws_1", "type": "web_search_call", "status": status,
                   "action": {"type": "search", "query": "weather"}})
        };
        let citation = json!({"type": "url_citation", "start_index": 0, "end_index": 5,
                              "url": "https://example.com/", "title": "Example"});
        let message = json!({"id": "msg_up", "type": "message", "status": "completed", "role": "assistant",
                             "content": [{"type": "output_text", "text": "Sunny", "annotations": [citation]}]});
        let vendor = [
            json!({"type": "response.created", "response": {"id": "resp_up"}}),
            json!({"type": "response.in_progress", "response": {"id": "resp_up"}}),
            json!({"type": "response.output_item.added", "output_index": 0, "item": search("in_progress")}),
            json!({"type": "response.web_search_call.in_progress", "output_index": 0, "item_id": "ws_1"}),
            json!({"type": "response.web_search_call.searching", "output_index": 0, "item_id": "ws_1"}),
            json!({"type": "response.web_search_call.completed", "output_index": 0, "item_id": "ws_1"}),
            json!({"type": "response.output_item.done", "output_index": 0, "item": search("completed")}),
            json!({"type": "response.output_item.added", "output_index": 1,
                   "item": {"id": "msg_up", "type": "message", "status": "in_progress", "role": "assistant", "content": []}}),
            json!({"type": "response.output_text.delta", "output_index": 1, "item_id": "msg_up",
                   "content_index": 0, "delta": "Sunny"}),
            json!({"type": "response.output_text.annotation.added", "output_index": 1, "item_id": "msg_up",
                   "content_index": 0, "annotation_index": 0, "annotation": citation}),
            json!({"type": "response.output_text.done", "output_index": 1, "item_id": "msg_up",
                   "content_index": 0, "text": "Sunny"}),
            json!({"type": "response.output_item.done", "output_index": 1, "item": message}),
            json!({"type": "response.metadata", "metadata": {}}),
            json!({"type": "response.completed", "response": {"id": "resp_up", "status": "completed",
                   "usage": {"input_tokens": 12807, "input_tokens_details": {"cached_tokens": 4352},
                             "output_tokens": 150, "output_tokens_details": {"reasoning_tokens": 97},
                             "total_tokens": 12957},
                   "tool_usage": {"web_search": {"num_requests": 1}}}}),
        ];
        let mut sse = String::new();
        for (sequence, event) in vendor.into_iter().enumerate() {
            let mut event = event;
            event["sequence_number"] = json!(sequence);
            sse.push_str(&format!(
                "event: {}\ndata: {event}\n\n",
                event["type"].as_str().unwrap()
            ));
        }
        let mut decoder = decoder::ResponsesDecoder::default();
        let mut projected = decoder.push(sse.as_bytes()).unwrap();
        projected.extend(decoder.finish().unwrap());

        let parsed = sample_request();
        let mut state =
            adaptor().initial_state(&parsed, RenderContext::new("resp_1", "msg_1", 123));
        let mut events = adaptor().render_stream_start(&parsed, &mut state).unwrap();
        for event in projected {
            events.extend(
                adaptor()
                    .render_stream_event(&parsed, &mut state, event)
                    .unwrap(),
            );
        }
        assert_eq!(
            event_names(&events),
            vec![
                "response.created",
                "response.in_progress",
                "response.output_item.added",
                "response.web_search_call.in_progress",
                "response.web_search_call.searching",
                "response.web_search_call.completed",
                "response.output_item.done",
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
                "response.output_text.annotation.added",
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.completed",
            ]
        );
        let data = |index: usize| match &events[index].data {
            WireEventData::Json(value) => value.clone(),
            _ => panic!("expected JSON event"),
        };
        assert_eq!(data(2)["item"], search("in_progress"));
        assert_eq!(data(4)["item_id"], "ws_1");
        assert_eq!(data(4)["output_index"], 0);
        assert_eq!(data(6)["item"], search("completed"));
        assert_eq!(data(10)["annotation"], citation);
        assert_eq!(data(10)["item_id"], "msg_1");
        let completed = data(14);
        assert_eq!(completed["response"]["output"][0], search("completed"));
        assert_eq!(
            completed["response"]["output"][1]["content"][0]["text"],
            "Sunny"
        );
        assert_eq!(
            completed["response"]["output"][1]["content"][0]["annotations"],
            json!([citation])
        );
        assert_eq!(completed["response"]["usage"]["input_tokens"], 12807);
    }

    #[test]
    fn parse_preserves_raw_request() {
        let parsed = sample_request();
        assert_eq!(parsed.model, "gpt-4.1-mini");
        assert_eq!(parsed.max_output_tokens, Some(64));
        assert_eq!(parsed.stream, Some(true));
        assert_eq!(parsed.raw.value()["metadata"]["request_id"], "r1");
        assert_eq!(parsed.raw.value()["seed"], 42);
        assert!(parsed.raw.bytes().starts_with(b"{"));
    }

    #[test]
    fn projection_sets_responses_execution_fields() {
        let parsed = sample_request();
        let execution = adaptor().to_execution_request(&parsed).unwrap();
        assert_eq!(execution.canonical.model.name, "gpt-4.1-mini");
        assert_eq!(
            execution.canonical.instructions.as_deref(),
            Some("Be brief.")
        );
        assert_eq!(execution.canonical.sampling.max_output_tokens, Some(64));
        assert_eq!(execution.canonical.tools.len(), 1);
        assert!(execution.canonical.reasoning.is_some());
        assert_eq!(
            execution.canonical.previous_response_id.as_deref(),
            Some("resp_prev")
        );
    }

    #[test]
    fn projection_handles_string_input_as_a_user_message() {
        let parsed = adaptor()
            .parse(raw(json!({"model": "m", "input": "hello"})))
            .unwrap();
        let execution = adaptor().to_execution_request(&parsed).unwrap();
        assert_eq!(
            execution.canonical.input,
            Input::Items(vec![InputItem::Message(Message::text("user", "hello"))])
        );
    }

    #[test]
    fn projection_preserves_builtin_tool_specs_as_raw_canonical_tools() {
        let tool = json!({
            "type": "web_search_preview",
            "user_location": {"type": "approximate", "city": "Zurich"}
        });
        let parsed = adaptor()
            .parse(raw(json!({
                "model": "m",
                "input": "hello",
                "tools": [tool.clone()]
            })))
            .unwrap();
        let execution = adaptor().to_execution_request(&parsed).unwrap();

        assert_eq!(execution.canonical.tools.len(), 1);
        assert_eq!(execution.canonical.tools[0].name, "web_search_preview");
        assert_eq!(
            execution.canonical.tools[0].kind,
            ToolKind::BuiltIn("web_search_preview".to_string())
        );
        assert_eq!(execution.canonical.tools[0].raw, tool);
    }

    #[test]
    fn render_non_streaming_text_response() {
        let parsed = sample_request();
        adaptor().to_execution_request(&parsed).unwrap();
        let response = adaptor()
            .render_response(
                &parsed,
                ExecutionResult {
                    output: vec![OutputItem::Text {
                        text: "hello".to_string(),
                        channel: TextChannel::Output,
                    }],
                    usage: Some(Usage {
                        input_tokens: Some(5),
                        output_tokens: Some(1),
                        total_tokens: Some(6),
                        cached_input_tokens: None,
                    }),
                    stop_reason: StopReason::EndOfText,
                    provenance: Some(Provenance {
                        commitment: Some("aa".repeat(32)),
                        provider: Some("secp256k1:02".into()),
                        transcript: Some("c2lnbmVk".into()),
                    }),
                    error: None,
                },
                RenderContext::new("resp_1", "msg_1", 123),
            )
            .unwrap();

        assert_eq!(response.status, 200);
        let body = match response.body {
            crate::WireBody::Json(body) => body,
            crate::WireBody::Bytes(_) => panic!("expected JSON response"),
        };
        assert_eq!(body["id"], "resp_1");
        assert_eq!(body["output"][0]["content"][0]["text"], "hello");
        assert_eq!(body["metadata"]["request_id"], "r1");
        assert_eq!(
            body["hellas"],
            json!({"commitment": "aa".repeat(32), "provider": "secp256k1:02", "transcript": "c2lnbmVk"})
        );
    }

    #[test]
    fn render_non_streaming_failed_response() {
        let parsed = sample_request();
        let response = adaptor()
            .render_response(
                &parsed,
                ExecutionResult {
                    output: vec![OutputItem::Text {
                        text: "partial".to_string(),
                        channel: TextChannel::Output,
                    }],
                    usage: None,
                    stop_reason: StopReason::Cancelled,
                    provenance: Some(Provenance {
                        commitment: Some("aa".repeat(32)),
                        provider: Some("secp256k1:02".into()),
                        transcript: Some("c2lnbmVk".into()),
                    }),
                    error: Some(crate::ExecutionErrorInfo {
                        message: "provider failed".to_string(),
                        code: Some("upstream_error".to_string()),
                    }),
                },
                RenderContext::new("resp_1", "msg_1", 123),
            )
            .unwrap();

        assert_eq!(response.status, 200);
        let body = match response.body {
            crate::WireBody::Json(body) => body,
            crate::WireBody::Bytes(_) => panic!("expected JSON response"),
        };
        assert_eq!(body["status"], "failed");
        assert_eq!(body["error"]["code"], "upstream_error");
        assert_eq!(body["error"]["message"], "provider failed");
        assert_eq!(body["output"][0]["status"], "incomplete");
        assert_eq!(body["output"][0]["content"][0]["text"], "partial");
        assert_eq!(
            body["hellas"],
            json!({"commitment": "aa".repeat(32), "provider": "secp256k1:02", "transcript": "c2lnbmVk"})
        );
    }

    #[test]
    fn render_non_streaming_tool_call_response() {
        let parsed = sample_request();
        let response = adaptor()
            .render_response(
                &parsed,
                ExecutionResult {
                    output: vec![OutputItem::ToolCall {
                        id: "call_1".to_string(),
                        name: "lookup".to_string(),
                        arguments: json!({"query": "tea"}),
                        namespace: None,
                    }],
                    usage: None,
                    stop_reason: StopReason::ToolCall,
                    provenance: None,
                    error: None,
                },
                RenderContext::new("resp_1", "msg_1", 123),
            )
            .unwrap();

        let body = match response.body {
            crate::WireBody::Json(body) => body,
            crate::WireBody::Bytes(_) => panic!("expected JSON response"),
        };
        assert_eq!(body["output"][0]["type"], "function_call");
        assert_eq!(body["output"][0]["call_id"], "call_1");
        assert_eq!(body["output"][0]["arguments"], "{\"query\":\"tea\"}");
    }

    #[test]
    fn render_stream_text_sequence() {
        let parsed = sample_request();
        let mut state =
            adaptor().initial_state(&parsed, RenderContext::new("resp_1", "msg_1", 123));
        let mut events = adaptor().render_stream_start(&parsed, &mut state).unwrap();
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::TextDelta {
                        index: 0,
                        delta: "hel".to_string(),
                        channel: TextChannel::Output,
                    },
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::TextDelta {
                        index: 0,
                        delta: "lo".to_string(),
                        channel: TextChannel::Output,
                    },
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::Finished {
                        stop_reason: StopReason::EndOfText,
                        usage: Some(Usage {
                            input_tokens: Some(5),
                            output_tokens: Some(1),
                            total_tokens: Some(6),
                            cached_input_tokens: None,
                        }),
                    },
                )
                .unwrap(),
        );

        let names = event_names(&events);
        assert_eq!(
            names,
            vec![
                "response.created",
                "response.in_progress",
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
                "response.output_text.delta",
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.completed",
            ]
        );
        let completed = match &events.last().unwrap().data {
            WireEventData::Json(value) => value,
            _ => panic!("expected JSON event"),
        };
        assert_eq!(
            completed["response"]["output"][0]["content"][0]["text"],
            "hello"
        );
        assert_eq!(completed["response"]["usage"]["total_tokens"], 6);
    }

    #[test]
    fn render_stream_max_output_emits_incomplete_response() {
        let parsed = sample_request();
        let mut state =
            adaptor().initial_state(&parsed, RenderContext::new("resp_1", "msg_1", 123));
        let mut events = adaptor().render_stream_start(&parsed, &mut state).unwrap();
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::TextDelta {
                        index: 0,
                        delta: "hel".to_string(),
                        channel: TextChannel::Output,
                    },
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::Finished {
                        stop_reason: StopReason::MaxOutputTokens,
                        usage: None,
                    },
                )
                .unwrap(),
        );

        let names = event_names(&events);
        assert_eq!(names.last().copied(), Some("response.incomplete"));
        let incomplete = match &events.last().unwrap().data {
            WireEventData::Json(value) => value,
            _ => panic!("expected JSON event"),
        };
        assert_eq!(incomplete["type"], "response.incomplete");
        assert_eq!(incomplete["response"]["status"], "incomplete");
        assert_eq!(
            incomplete["response"]["incomplete_details"]["reason"],
            "max_output_tokens"
        );
        assert_eq!(incomplete["response"]["output"][0]["status"], "incomplete");
    }

    #[test]
    fn render_stream_error_emits_failed_response() {
        let parsed = sample_request();
        let mut state =
            adaptor().initial_state(&parsed, RenderContext::new("resp_1", "msg_1", 123));
        let mut events = adaptor().render_stream_start(&parsed, &mut state).unwrap();
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::TextDelta {
                        index: 0,
                        delta: "hel".to_string(),
                        channel: TextChannel::Output,
                    },
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::Error {
                        message: "provider failed".to_string(),
                        code: Some("upstream_error".to_string()),
                    },
                )
                .unwrap(),
        );

        let failed = match &events.last().unwrap().data {
            WireEventData::Json(value) => value,
            _ => panic!("expected JSON event"),
        };
        assert_eq!(
            events.last().unwrap().name.as_deref(),
            Some("response.failed")
        );
        assert_eq!(failed["response"]["status"], "failed");
        assert_eq!(failed["response"]["error"]["code"], "upstream_error");
        assert_eq!(failed["response"]["error"]["message"], "provider failed");
        assert_eq!(failed["response"]["output"][0]["status"], "incomplete");
    }

    #[test]
    fn render_stream_reasoning_sequence() {
        let parsed = sample_request();
        let mut state =
            adaptor().initial_state(&parsed, RenderContext::new("resp_1", "msg_1", 123));
        let mut events = adaptor().render_stream_start(&parsed, &mut state).unwrap();
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::TextDelta {
                        index: 0,
                        delta: "thinking".to_string(),
                        channel: TextChannel::Reasoning,
                    },
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::Finished {
                        stop_reason: StopReason::EndOfText,
                        usage: None,
                    },
                )
                .unwrap(),
        );

        let names = event_names(&events);
        assert_eq!(
            names,
            vec![
                "response.created",
                "response.in_progress",
                "response.output_item.added",
                "response.reasoning_summary_part.added",
                "response.reasoning_summary_text.delta",
                "response.reasoning_summary_text.done",
                "response.reasoning_summary_part.done",
                "response.output_item.done",
                "response.completed",
            ]
        );

        let added = match &events[2].data {
            WireEventData::Json(value) => value,
            _ => panic!("expected reasoning added event"),
        };
        assert_eq!(added["output_index"], 0);
        assert_eq!(added["item"]["type"], "reasoning");

        let completed = match &events.last().unwrap().data {
            WireEventData::Json(value) => value,
            _ => panic!("expected completed event"),
        };
        assert_eq!(completed["response"]["output"][0]["type"], "reasoning");
        assert_eq!(
            completed["response"]["output"][0]["summary"][0]["text"],
            "thinking"
        );
    }

    #[test]
    fn render_stream_tool_call_sequence() {
        let parsed = sample_request();
        let mut state =
            adaptor().initial_state(&parsed, RenderContext::new("resp_1", "msg_1", 123));
        let mut events = adaptor().render_stream_start(&parsed, &mut state).unwrap();
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::ToolCallStart(crate::ToolCallStart {
                        index: 0,
                        id: Some("call_1".to_string()),
                        name: "lookup".to_string(),
                    }),
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::ToolCallArgumentsDelta(crate::ToolCallArgumentsDelta {
                        index: 0,
                        delta: "{\"query\":\"tea\"}".to_string(),
                    }),
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::ToolCallEnd(crate::ToolCallEnd {
                        index: 0,
                        arguments: json!({"query": "tea"}),
                        namespace: None,
                        incomplete: false,
                    }),
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::Finished {
                        stop_reason: StopReason::ToolCall,
                        usage: Some(Usage {
                            input_tokens: Some(5),
                            output_tokens: Some(1),
                            total_tokens: Some(6),
                            cached_input_tokens: None,
                        }),
                    },
                )
                .unwrap(),
        );

        let names = event_names(&events);
        assert_eq!(
            names,
            vec![
                "response.created",
                "response.in_progress",
                "response.output_item.added",
                "response.function_call_arguments.delta",
                "response.function_call_arguments.done",
                "response.output_item.done",
                "response.completed",
            ]
        );

        let tool_added = match &events[2].data {
            WireEventData::Json(value) => value,
            _ => panic!("expected tool-call added event"),
        };
        assert_eq!(tool_added["output_index"], 0);
        assert_eq!(tool_added["item"]["id"], "call_1");
        assert_eq!(tool_added["item"]["name"], "lookup");
        assert_eq!(tool_added["item"]["arguments"], "");

        let args_delta = match &events[3].data {
            WireEventData::Json(value) => value,
            _ => panic!("expected tool-call arguments delta"),
        };
        assert_eq!(args_delta["item_id"], "call_1");
        assert_eq!(args_delta["delta"], "{\"query\":\"tea\"}");

        let args_done = match &events[4].data {
            WireEventData::Json(value) => value,
            _ => panic!("expected tool-call arguments done"),
        };
        assert_eq!(args_done["arguments"], "{\"query\":\"tea\"}");

        let completed = match &events.last().unwrap().data {
            WireEventData::Json(value) => value,
            _ => panic!("expected completed event"),
        };
        assert_eq!(completed["response"]["output"][0]["type"], "function_call");
        assert_eq!(completed["response"]["output"][0]["call_id"], "call_1");
        assert_eq!(
            completed["response"]["output"][0]["arguments"],
            "{\"query\":\"tea\"}"
        );
    }

    #[test]
    fn render_stream_tool_first_then_text_preserves_output_order() {
        let parsed = sample_request();
        let mut state =
            adaptor().initial_state(&parsed, RenderContext::new("resp_1", "msg_1", 123));
        let mut events = adaptor().render_stream_start(&parsed, &mut state).unwrap();
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::ToolCallStart(crate::ToolCallStart {
                        index: 0,
                        id: Some("call_1".to_string()),
                        name: "lookup".to_string(),
                    }),
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::ToolCallEnd(crate::ToolCallEnd {
                        index: 0,
                        arguments: json!({"query": "tea"}),
                        namespace: None,
                        incomplete: false,
                    }),
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::TextDelta {
                        index: 0,
                        delta: "after".to_string(),
                        channel: TextChannel::Output,
                    },
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::Finished {
                        stop_reason: StopReason::ToolCall,
                        usage: None,
                    },
                )
                .unwrap(),
        );

        let tool_added = match &events[2].data {
            WireEventData::Json(value) => value,
            _ => panic!("expected tool-call added event"),
        };
        assert_eq!(tool_added["output_index"], 0);
        let text_added = events
            .iter()
            .find_map(|event| match &event.data {
                WireEventData::Json(value)
                    if event.name.as_deref() == Some("response.output_item.added")
                        && value["item"]["type"] == "message" =>
                {
                    Some(value)
                }
                _ => None,
            })
            .expect("text item should be added after tool call");
        assert_eq!(text_added["output_index"], 1);

        let completed = match &events.last().unwrap().data {
            WireEventData::Json(value) => value,
            _ => panic!("expected completed event"),
        };
        assert_eq!(completed["response"]["output"][0]["type"], "function_call");
        assert_eq!(completed["response"]["output"][1]["type"], "message");
        assert_eq!(
            completed["response"]["output"][1]["content"][0]["text"],
            "after"
        );
    }

    #[test]
    fn render_stream_structured_delta_starts_message_item_after_tool_call() {
        let parsed = sample_request();
        let mut state =
            adaptor().initial_state(&parsed, RenderContext::new("resp_1", "msg_1", 123));
        let mut events = adaptor().render_stream_start(&parsed, &mut state).unwrap();
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::ToolCallStart(crate::ToolCallStart {
                        index: 0,
                        id: Some("call_1".to_string()),
                        name: "lookup".to_string(),
                    }),
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::StructuredOutputDelta(crate::StructuredDelta::Json(json!({
                        "answer": "after"
                    }))),
                )
                .unwrap(),
        );
        events.extend(
            adaptor()
                .render_stream_event(
                    &parsed,
                    &mut state,
                    OutputEvent::Finished {
                        stop_reason: StopReason::ToolCall,
                        usage: None,
                    },
                )
                .unwrap(),
        );

        let text_delta = events
            .iter()
            .find_map(|event| match &event.data {
                WireEventData::Json(value)
                    if event.name.as_deref() == Some("response.output_text.delta") =>
                {
                    Some(value)
                }
                _ => None,
            })
            .expect("structured delta should render as output text");
        assert_eq!(text_delta["output_index"], 1);
        assert_eq!(text_delta["delta"], "{\"answer\":\"after\"}");

        let completed = match &events.last().unwrap().data {
            WireEventData::Json(value) => value,
            _ => panic!("expected completed event"),
        };
        assert_eq!(completed["response"]["output"][0]["type"], "function_call");
        assert_eq!(completed["response"]["output"][1]["type"], "message");
        assert_eq!(
            completed["response"]["output"][1]["content"][0]["text"],
            "{\"answer\":\"after\"}"
        );
    }

    #[test]
    fn projection_carries_namespaces_reasoning_items_and_options() {
        let reasoning =
            json!({"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "gAAA"});
        let parsed = adaptor()
            .parse(raw(json!({
                "model": "m",
                "input": [
                    reasoning.clone(),
                    {"type": "function_call", "call_id": "call_1", "name": "spawn_agent",
                     "namespace": "collaboration", "arguments": "{}"}
                ],
                "tools": [{"type": "namespace", "name": "collaboration", "description": "Agents",
                           "tools": [{"type": "function", "name": "spawn_agent", "parameters": {"type": "object"}}]}],
                "reasoning": {"effort": "xhigh", "summary": "auto"},
                "include": ["reasoning.encrypted_content", "message.output_text.logprobs"]
            })))
            .unwrap();
        let canonical = adaptor().to_execution_request(&parsed).unwrap().canonical;
        assert_eq!(
            canonical.input,
            Input::Items(vec![
                InputItem::Reasoning(ReasoningItem::Responses(reasoning)),
                InputItem::ToolCall {
                    id: "call_1".into(),
                    name: "spawn_agent".into(),
                    namespace: Some("collaboration".into()),
                    arguments: json!("{}"),
                },
            ])
        );
        assert_eq!(
            canonical.tools[0].namespace,
            Some(crate::ToolNamespace {
                name: "collaboration".into(),
                description: Some("Agents".into()),
            })
        );
        assert_eq!(
            canonical.reasoning,
            Some(ReasoningOptions {
                effort: Some(crate::ReasoningEffort::Xhigh),
                budget_tokens: None,
                summary: Some(crate::ReasoningSummary::Auto),
            })
        );
        assert!(canonical.replayable_reasoning);
        assert!(canonical.sampling.logprobs);

        for request in [
            json!({"model": "m", "input": "hi", "reasoning": {"effort": "maximal"}}),
            json!({"model": "m", "input": "hi", "reasoning": {"budget_tokens": 9}}),
            json!({"model": "m", "input": "hi", "tools": [{"type": "namespace", "name": "a",
                   "tools": [{"type": "namespace", "name": "b", "tools": []}]}]}),
        ] {
            let parsed = adaptor().parse(raw(request.clone())).unwrap();
            assert!(
                adaptor().to_execution_request(&parsed).is_err(),
                "accepted {request}"
            );
        }
    }

    #[test]
    fn render_carries_reasoning_items_logprobs_and_namespaces() {
        let parsed = adaptor()
            .parse(raw(json!({"model": "m", "input": "hi"})))
            .unwrap();
        let reasoning = json!({"type": "reasoning", "id": "rs_1",
                               "summary": [{"type": "summary_text", "text": "plan"}],
                               "encrypted_content": "gAAA"});
        let logprobs = vec![crate::TokenLogprob {
            token: "ok".into(),
            logprob: -0.5,
            bytes: Some(b"ok".to_vec()),
            top_logprobs: vec![crate::TokenLogprob {
                token: "no".into(),
                logprob: -2.0,
                bytes: None,
                top_logprobs: Vec::new(),
            }],
        }];
        let events = vec![
            OutputEvent::TextDelta {
                index: 0,
                delta: "plan".into(),
                channel: TextChannel::Reasoning,
            },
            OutputEvent::ReasoningItem(ReasoningItem::Responses(reasoning.clone())),
            OutputEvent::ToolCallStart(ToolCallStart {
                index: 0,
                id: Some("call_1".into()),
                name: "spawn_agent".into(),
            }),
            OutputEvent::ToolCallEnd(crate::ToolCallEnd {
                index: 0,
                arguments: json!({}),
                namespace: Some("collaboration".into()),
                incomplete: false,
            }),
            OutputEvent::TextDelta {
                index: 1,
                delta: "ok".into(),
                channel: TextChannel::Output,
            },
            OutputEvent::Logprobs(logprobs.clone()),
            OutputEvent::Finished {
                stop_reason: StopReason::ToolCall,
                usage: None,
            },
        ];
        let mut state = adaptor().initial_state(&parsed, RenderContext::new("resp_1", "msg_1", 1));
        let mut rendered = adaptor().render_stream_start(&parsed, &mut state).unwrap();
        for event in events {
            rendered.extend(
                adaptor()
                    .render_stream_event(&parsed, &mut state, event)
                    .unwrap(),
            );
        }
        event_names(&rendered);
        let sent: Vec<_> = rendered
            .into_iter()
            .map(|event| match event.data {
                WireEventData::Json(value) => value,
                _ => panic!("expected JSON event"),
            })
            .collect();
        let done: Vec<_> = sent
            .iter()
            .filter(|event| event["type"] == "response.output_item.done")
            .map(|event| event["item"].clone())
            .collect();
        let expected_logprobs = json!([{"token": "ok", "logprob": -0.5, "bytes": [111, 107],
                                        "top_logprobs": [{"token": "no", "logprob": -2.0, "bytes": null, "top_logprobs": []}]}]);
        for items in [
            &done,
            sent.last().unwrap()["response"]["output"]
                .as_array()
                .unwrap(),
        ] {
            assert_eq!(items[0], reasoning);
            assert_eq!(items[1]["namespace"], "collaboration");
            assert_eq!(items[2]["content"][0]["logprobs"], expected_logprobs);
        }

        let response = adaptor()
            .render_response(
                &parsed,
                ExecutionResult {
                    output: vec![
                        OutputItem::Text {
                            text: "plan".into(),
                            channel: TextChannel::Reasoning,
                        },
                        OutputItem::Reasoning(ReasoningItem::Responses(reasoning.clone())),
                        OutputItem::Text {
                            text: "ok".into(),
                            channel: TextChannel::Output,
                        },
                        OutputItem::Logprobs(logprobs),
                    ],
                    usage: None,
                    stop_reason: StopReason::EndOfText,
                    provenance: None,
                    error: None,
                },
                RenderContext::new("resp_1", "msg_1", 1),
            )
            .unwrap();
        let crate::WireBody::Json(body) = response.body else {
            panic!("expected JSON response");
        };
        let output = body["output"].as_array().unwrap();
        assert_eq!(output.len(), 2);
        assert_eq!(output[0]["content"][0]["logprobs"], expected_logprobs);
        assert_eq!(output[1], reasoning);
    }

    /// An explicit null is an absent field: the seller leaves it out of every
    /// item it forwards untyped, and a typed optional field set to null is
    /// as if unset.
    #[test]
    fn null_fields_are_absent_when_the_seller_encodes() {
        use crate::seller::{Dialect, Seller};
        let parsed = adaptor()
            .parse(raw(
                json!({"model": "m", "tool_choice": null, "reasoning": null,
                "text": {"format": null},
                "input": [
                    {"type": "message", "role": "user", "content": [
                        {"type": "input_audio", "input_audio": {"data": "x"}, "detail": null},
                    ]},
                    {"type": "reasoning", "id": "rs_1", "summary": [], "content": null,
                        "encrypted_content": "SEALED"},
                    {"type": "item_reference", "id": "it_1", "status": null},
                ]}),
            ))
            .unwrap();
        let canonical = adaptor().to_execution_request(&parsed).unwrap().canonical;
        assert_eq!(canonical.tool_choice, ToolChoice::Auto);
        assert!(canonical.response_format.is_none());
        let body = Seller {
            dialect: Dialect::OpenaiResponses,
            quirks: Default::default(),
        }
        .encode(&canonical, Some(Dialect::OpenaiResponses))
        .unwrap()
        .body;
        assert_eq!(
            body["input"],
            json!([
                {"type": "message", "role": "user", "content": [
                    {"type": "input_audio", "input_audio": {"data": "x"}},
                ]},
                {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "SEALED"},
                {"type": "item_reference", "id": "it_1"},
            ])
        );
        for key in ["tool_choice", "reasoning", "text"] {
            assert!(body.get(key).is_none(), "{key}: {body:?}");
        }
    }
}
