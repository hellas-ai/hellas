use serde::{Deserialize, de::IntoDeserializer};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use std::collections::{BTreeSet, HashMap, VecDeque};

use crate::{
    AdaptorError, AdaptorResult, CacheBreakpoint, CanonicalExecution, ContentPart,
    ExecutionRequest, ExecutionResult, HistoricalToolCall, Input, InputItem, Message, ModelRef,
    OutputEvent, OutputItem, RawRequest, ReasoningItem, ReasoningOptions, RenderContext,
    StopReason, TextChannel, ToolChoice, ToolKind, ToolSpec, WireAdaptor, WireResponse,
    WireStreamEvent,
    execution::{delivered_stop, unfinished_call},
    json::{
        attach_hellas, json_to_wire_string, optional_array, optional_bool, optional_f32,
        optional_string, required_array, required_string, structured_delta_string,
    },
};

#[derive(Clone, Copy, Debug, Default)]
pub struct AnthropicMessagesAdaptor;

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedAnthropicMessageRequest {
    pub raw: RawRequest,
    pub model: String,
    pub max_tokens: u32,
    pub stream: Option<bool>,
    canonical: CanonicalExecution,
}

/// A Messages stream has one block open at a time. While that is a tool's,
/// everything else waits for it, so calls a seller interleaves arrive whole
/// and in order.
#[derive(Clone, Debug, PartialEq)]
pub struct AnthropicMessagesStreamState {
    id: String,
    model: String,
    started: bool,
    usage: Option<crate::Usage>,
    provenance: Option<crate::Provenance>,
    /// How many blocks have begun.
    blocks: usize,
    open: Option<Block>,
    /// What waits for the open tool block to end, in order.
    waiting: VecDeque<Waiting>,
    /// Where in `waiting` each call is, counted from the first ever to wait.
    slots: HashMap<usize, usize>,
    /// How many have left `waiting`.
    released: usize,
    /// Tool calls begun, by event index.
    calls: BTreeSet<usize>,
    unfinished_call: bool,
    stop_sequence: Option<String>,
    /// Events not yet returned.
    events: Vec<WireStreamEvent>,
}

/// What waits for its turn to be rendered: a call with all of it that has
/// arrived, or another event.
#[derive(Clone, Debug, PartialEq)]
enum Waiting {
    Tool(usize, Vec<OutputEvent>),
    Other(OutputEvent),
}

/// An open block and the event index it takes content from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Block {
    Text(usize),
    /// The model declining to answer, kept apart from any answer.
    Refusal(usize),
    Thinking(usize),
    Tool(usize),
}

/// The Anthropic error type of a failure reported with HTTP `status`.
fn error_type(status: u16) -> &'static str {
    match status {
        400 | 409 | 422 => "invalid_request_error",
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        413 => "request_too_large",
        429 => "rate_limit_error",
        503 | 529 => "overloaded_error",
        _ => "api_error",
    }
}

/// A refusal or failure as the Anthropic Messages API reports it.
pub fn render_error(status: u16, message: String) -> WireResponse {
    WireResponse::json(
        status,
        json!({ "type": "error", "error": { "type": error_type(status), "message": message } }),
    )
}

impl WireAdaptor for AnthropicMessagesAdaptor {
    type ParsedRequest = ParsedAnthropicMessageRequest;
    type StreamState = AnthropicMessagesStreamState;

    fn parse(&self, raw: RawRequest) -> AdaptorResult<Self::ParsedRequest> {
        ParsedAnthropicMessageRequest::parse(raw)
    }

    fn to_execution_request(
        &self,
        request: &Self::ParsedRequest,
    ) -> AdaptorResult<ExecutionRequest> {
        request.to_execution_request()
    }

    fn initial_state(
        &self,
        request: &Self::ParsedRequest,
        context: RenderContext,
    ) -> Self::StreamState {
        AnthropicMessagesStreamState {
            id: context.response_id,
            model: request.model.clone(),
            started: false,
            usage: None,
            provenance: None,
            blocks: 0,
            open: None,
            waiting: VecDeque::new(),
            slots: HashMap::new(),
            released: 0,
            calls: BTreeSet::new(),
            unfinished_call: false,
            stop_sequence: None,
            events: Vec::new(),
        }
    }

    fn render_response(
        &self,
        request: &Self::ParsedRequest,
        result: ExecutionResult,
        context: RenderContext,
    ) -> AdaptorResult<WireResponse> {
        if let Some(error) = result.error {
            return Ok(WireResponse::json(
                500,
                attach_hellas(
                    json!({
                        "type": "error",
                        "error": {
                            "type": error.code.unwrap_or_else(|| "api_error".to_string()),
                            "message": error.message,
                        }
                    }),
                    result.provenance.as_ref(),
                ),
            ));
        }
        let stop_reason = delivered_stop(result.stop_reason, unfinished_call(&result.output));
        let stop = stop_json(stop_reason, result.stop_sequence.as_deref());
        let mut body = json!({
            "id": context.response_id,
            "type": "message",
            "role": "assistant",
            "content": output_blocks_json(&result.output)?,
            "model": request.model,
        });
        for (field, value) in stop {
            body[field] = value;
        }
        if let Some(usage) = result.usage {
            body["usage"] = usage_json(usage);
        }
        Ok(WireResponse::json(
            200,
            attach_hellas(body, result.provenance.as_ref()),
        ))
    }

    /// `message_start` states the seller's input counts, so it goes with the
    /// first event, which may bring them.
    fn render_stream_start(
        &self,
        _request: &Self::ParsedRequest,
        _state: &mut Self::StreamState,
    ) -> AdaptorResult<Vec<WireStreamEvent>> {
        Ok(Vec::new())
    }

    fn render_error(&self, status: u16, message: String) -> WireResponse {
        render_error(status, message)
    }

    fn error_code(&self, status: u16) -> Option<String> {
        Some(error_type(status).to_string())
    }

    fn attest(&self, state: &mut Self::StreamState, provenance: crate::Provenance) {
        crate::execution::merge_provenance(&mut state.provenance, provenance);
    }

    fn render_stream_event(
        &self,
        _request: &Self::ParsedRequest,
        state: &mut Self::StreamState,
        event: OutputEvent,
    ) -> AdaptorResult<Vec<WireStreamEvent>> {
        if let OutputEvent::Provenance(provenance) = event {
            self.attest(state, provenance.into());
            return Ok(Vec::new());
        }
        if let OutputEvent::Usage(usage) = event {
            state.usage = Some(usage);
        }
        state.start();
        state.render(event)?;
        Ok(std::mem::take(&mut state.events))
    }
}

impl ParsedAnthropicMessageRequest {
    fn parse(raw: RawRequest) -> AdaptorResult<Self> {
        let object = raw.value().as_object().ok_or_else(|| {
            AdaptorError::invalid_request("Anthropic Messages request must be a JSON object")
        })?;
        // These controls have no canonical equivalent. Metadata and cache hints
        // remain harmless, but execution-affecting options must not disappear.
        reject_fields(
            object,
            &["top_k", "output_format", "container", "mcp_servers"],
        )?;
        if let Some(edits) = crate::json::present(object, "context_management") {
            validate_context_management(edits)?;
        }
        let model = required_string(object, "model")?;
        let max_tokens = required_u32(object, "max_tokens")?;
        let stream = optional_bool(object, "stream")?;
        let mut tools = optional_array(object, "tools")?
            .unwrap_or_default()
            .iter()
            .map(project_tool)
            .collect::<AdaptorResult<Vec<_>>>()?;
        let mut items = Vec::new();
        let system = text_content(crate::json::present(object, "system"))?;
        if !system.is_empty() {
            items.push(InputItem::Message(Message {
                role: "system".into(),
                content: system,
                name: None,
                tool_calls: Vec::new(),
            }));
        }
        for message in required_array(object, "messages")? {
            project_message(&message, &mut items, &mut tools)?;
        }
        let mut canonical =
            CanonicalExecution::new(ModelRef::new(model.clone()), Input::Items(items));
        canonical.sampling.max_output_tokens = Some(max_tokens);
        canonical.sampling.temperature = probability(object, "temperature")?;
        canonical.sampling.top_p = probability(object, "top_p")?;
        canonical.sampling.stop = optional_array(object, "stop_sequences")?
            .unwrap_or_default()
            .iter()
            .map(|value| {
                value.as_str().map(str::to_owned).ok_or_else(|| {
                    AdaptorError::invalid_request("`stop_sequences` entries must be strings")
                })
            })
            .collect::<AdaptorResult<_>>()?;
        canonical.tools = tools
            .into_iter()
            .filter_map(|(tool, loaded)| loaded.then_some(tool))
            .collect();
        if let Some(value) = crate::json::present(object, "tool_choice") {
            let projected = project_tool_choice(value)?;
            canonical.tool_choice = projected.choice;
            canonical.sampling.parallel_tool_calls = projected.parallel_tool_calls;
        }
        let budget_tokens = crate::json::present(object, "thinking")
            .map(thinking_budget)
            .transpose()?
            .flatten();
        let effort = crate::json::present(object, "output_config")
            .map(output_effort)
            .transpose()?
            .flatten();
        if effort.is_some() || budget_tokens.is_some() {
            canonical.reasoning = Some(ReasoningOptions {
                effort,
                budget_tokens,
                summary: None,
            });
        }
        Ok(Self {
            raw,
            model,
            max_tokens,
            stream,
            canonical,
        })
    }

    fn to_execution_request(&self) -> AdaptorResult<ExecutionRequest> {
        Ok(ExecutionRequest::new(self.canonical.clone()))
    }
}

fn reject_fields(object: &JsonMap<String, JsonValue>, fields: &[&str]) -> AdaptorResult<()> {
    for field in fields {
        if object.get(*field).is_some_and(|value| !value.is_null()) {
            return Err(AdaptorError::invalid_request(format!(
                "Anthropic `{field}` is not supported"
            )));
        }
    }
    Ok(())
}

fn probability(object: &JsonMap<String, JsonValue>, key: &str) -> AdaptorResult<Option<f32>> {
    let value = optional_f32(object, key)?;
    if value.is_some_and(|value| !(0.0..=1.0).contains(&value)) {
        return Err(AdaptorError::invalid_request(format!(
            "`{key}` must be between 0 and 1"
        )));
    }
    Ok(value)
}

fn project_message(
    value: &JsonValue,
    items: &mut Vec<InputItem>,
    tools: &mut [(ToolSpec, bool)],
) -> AdaptorResult<()> {
    let object = value
        .as_object()
        .ok_or_else(|| AdaptorError::invalid_request("Anthropic message must be a JSON object"))?;
    let role = required_string(object, "role")?;
    if !matches!(role.as_str(), "user" | "assistant" | "system") {
        return Err(AdaptorError::invalid_request(
            "Anthropic message role must be user, assistant or system",
        ));
    }
    let content = object
        .get("content")
        .ok_or_else(|| AdaptorError::invalid_request("Anthropic message missing `content`"))?;
    if let JsonValue::String(text) = content {
        items.push(InputItem::Message(Message::text(role, text.clone())));
        return Ok(());
    }
    let blocks = content.as_array().ok_or_else(|| {
        AdaptorError::invalid_request("Anthropic message `content` must be a string or block array")
    })?;
    let mut message = Message {
        role,
        content: Vec::new(),
        name: None,
        tool_calls: Vec::new(),
    };
    let start = items.len();
    // One item holds text, then calls. Text after a call, or thinking after
    // either, begins another item of the same turn, in its order.
    fn next(message: &mut Message, items: &mut Vec<InputItem>) {
        let role = message.role.clone();
        let done = std::mem::replace(
            message,
            Message {
                role,
                content: Vec::new(),
                name: None,
                tool_calls: Vec::new(),
            },
        );
        if !done.content.is_empty() || !done.tool_calls.is_empty() {
            items.push(InputItem::Message(done));
        }
    }
    for block in blocks {
        let block = block.as_object().ok_or_else(|| {
            AdaptorError::invalid_request("Anthropic content block must be a JSON object")
        })?;
        match required_string(block, "type")?.as_str() {
            "text" => {
                if !message.tool_calls.is_empty() {
                    next(&mut message, items);
                }
                message.content.push(text_part(block)?);
            }
            "thinking" | "redacted_thinking" if message.role == "assistant" => {
                next(&mut message, items);
                items.push(InputItem::Reasoning(ReasoningItem::Messages(
                    JsonValue::Object(block.clone()),
                )));
            }
            "tool_use" if message.role == "assistant" => {
                message.tool_calls.push(HistoricalToolCall {
                    id: required_string(block, "id")?,
                    name: required_string(block, "name")?,
                    arguments: required_object(block, "input", "tool_use")?,
                });
            }
            "tool_result" if message.role == "user" => {
                if !message.content.is_empty() {
                    return Err(AdaptorError::invalid_request(
                        "tool_result blocks must precede user text",
                    ));
                }
                let is_error = optional_bool(block, "is_error")?;
                let failed = is_error == Some(true);
                let mut output = tool_result_content(block.get("content"), failed, tools)?;
                // The result's breakpoint is its last part's.
                if let Some(ContentPart::Text { cache, .. }) = output.last_mut() {
                    *cache = CacheBreakpoint::of(block).or(cache.take());
                }
                items.push(InputItem::ToolResult {
                    call_id: required_string(block, "tool_use_id")?,
                    output,
                    is_error,
                });
            }
            kind => {
                return Err(AdaptorError::invalid_request(format!(
                    "unsupported Anthropic {kind} block in {} message",
                    message.role
                )));
            }
        }
    }
    if items.len() == start && message.content.is_empty() && message.tool_calls.is_empty() {
        items.push(InputItem::Message(message));
    } else {
        next(&mut message, items);
    }
    Ok(())
}

/// A tool definition and whether it has been loaded into the conversation.
fn project_tool(value: &JsonValue) -> AdaptorResult<(ToolSpec, bool)> {
    let object = value
        .as_object()
        .ok_or_else(|| AdaptorError::invalid_request("Anthropic tool must be a JSON object"))?;
    if optional_string(object, "type")?.is_some_and(|kind| kind != "custom") {
        return Err(AdaptorError::invalid_request(
            "only custom function tools are supported",
        ));
    }
    if optional_bool(object, "strict")? == Some(true) {
        return Err(AdaptorError::invalid_request(
            "tool `strict` is not supported",
        ));
    }
    reject_fields(object, &["allowed_callers", "input_examples"])?;
    let tool = ToolSpec {
        name: required_string(object, "name")?,
        description: optional_string(object, "description")?,
        parameters: required_object(object, "input_schema", "tool")?,
        strict: None,
        kind: ToolKind::Function,
        namespace: None,
        cache: CacheBreakpoint::of(object),
        raw: value.clone(),
    };
    Ok((tool, optional_bool(object, "defer_loading")? != Some(true)))
}

/// Client-side ToolSearch returns references to definitions in this request.
/// Load each discovered tool once and include its name in the search result. A
/// search that `failed` loads nothing, and the result says so.
fn tool_result_content(
    value: Option<&JsonValue>,
    failed: bool,
    tools: &mut [(ToolSpec, bool)],
) -> AdaptorResult<Vec<ContentPart>> {
    let Some(JsonValue::Array(blocks)) = value else {
        return text_content(value);
    };
    let mut output = Vec::new();
    for block in blocks {
        let block = block.as_object().ok_or_else(|| {
            AdaptorError::invalid_request("tool result block must be a JSON object")
        })?;
        match required_string(block, "type")?.as_str() {
            "text" => output.push(text_part(block)?),
            "tool_reference" => {
                let name = required_string(block, "tool_name")?;
                let (_, loaded) = tools
                    .iter_mut()
                    .find(|(tool, _)| tool.name == name)
                    .ok_or_else(|| {
                        AdaptorError::invalid_request(format!(
                            "tool_reference names unknown tool `{name}`"
                        ))
                    })?;
                let text = if failed {
                    format!("Failed to load tool: {name}\n")
                } else if !std::mem::replace(loaded, true) {
                    format!("Loaded tool: {name}\n")
                } else {
                    continue;
                };
                output.push(ContentPart::Text { text, cache: None });
            }
            _ => {
                return Err(AdaptorError::invalid_request(
                    "only text and tool_reference result blocks are supported",
                ));
            }
        }
    }
    Ok(output)
}

/// An Anthropic `tool_choice` and the parallel-call permission it carries.
struct ProjectedToolChoice {
    choice: ToolChoice,
    parallel_tool_calls: Option<bool>,
}

fn project_tool_choice(value: &JsonValue) -> AdaptorResult<ProjectedToolChoice> {
    let object = value
        .as_object()
        .ok_or_else(|| AdaptorError::invalid_request("`tool_choice` must be a JSON object"))?;
    let tool_type = required_string(object, "type")?;
    let disable_parallel = optional_bool(object, "disable_parallel_tool_use")?;
    let choice = match tool_type.as_str() {
        "auto" => ToolChoice::Auto,
        "any" => ToolChoice::Required,
        "none" => {
            if disable_parallel.is_some() {
                return Err(AdaptorError::invalid_request(
                    "`disable_parallel_tool_use` is not valid on Anthropic tool_choice type `none`",
                ));
            }
            ToolChoice::None
        }
        "tool" => ToolChoice::Tool {
            name: required_string(object, "name")?,
            namespace: None,
        },
        tool_type => {
            return Err(AdaptorError::invalid_request(format!(
                "unsupported Anthropic tool_choice type `{tool_type}`"
            )));
        }
    };
    Ok(ProjectedToolChoice {
        choice,
        parallel_tool_calls: disable_parallel.map(|disable| !disable),
    })
}

fn required_object(
    object: &JsonMap<String, JsonValue>,
    key: &str,
    owner: &str,
) -> AdaptorResult<JsonValue> {
    object
        .get(key)
        .filter(|value| value.is_object())
        .cloned()
        .ok_or_else(|| {
            AdaptorError::invalid_request(format!("Anthropic {owner} `{key}` must be an object"))
        })
}

fn text_part(block: &JsonMap<String, JsonValue>) -> AdaptorResult<ContentPart> {
    if optional_array(block, "citations")?.is_some_and(|citations| !citations.is_empty()) {
        return Err(AdaptorError::invalid_request(
            "text citations are not supported by the chat template",
        ));
    }
    Ok(ContentPart::Text {
        text: required_string(block, "text")?,
        cache: CacheBreakpoint::of(block),
    })
}

fn text_content(value: Option<&JsonValue>) -> AdaptorResult<Vec<ContentPart>> {
    match value {
        None => Ok(Vec::new()),
        Some(JsonValue::String(text)) => Ok(vec![ContentPart::Text {
            text: text.clone(),
            cache: None,
        }]),
        Some(JsonValue::Array(blocks)) => blocks
            .iter()
            .map(|block| {
                let block = block.as_object().ok_or_else(|| {
                    AdaptorError::invalid_request("text block must be a JSON object")
                })?;
                if required_string(block, "type")? != "text" {
                    return Err(AdaptorError::invalid_request(
                        "only text content blocks are supported",
                    ));
                }
                text_part(block)
            })
            .collect(),
        _ => Err(AdaptorError::invalid_request(
            "content must be a string or text block array",
        )),
    }
}

/// The thinking budget `thinking` asks for, if any. Adaptive thinking leaves the
/// choice to the model, so a model that does not think satisfies it.
fn thinking_budget(value: &JsonValue) -> AdaptorResult<Option<u32>> {
    let object = value
        .as_object()
        .ok_or_else(|| AdaptorError::invalid_request("`thinking` must be a JSON object"))?;
    match required_string(object, "type")?.as_str() {
        "enabled" => required_u32(object, "budget_tokens").map(Some),
        "adaptive" | "disabled" => Ok(None),
        other => Err(AdaptorError::invalid_request(format!(
            "unsupported Anthropic thinking type `{other}`"
        ))),
    }
}

fn output_effort(value: &JsonValue) -> AdaptorResult<Option<crate::ReasoningEffort>> {
    let object = value
        .as_object()
        .ok_or_else(|| AdaptorError::invalid_request("`output_config` must be a JSON object"))?;
    for key in object.keys() {
        if key != "effort" {
            return Err(AdaptorError::invalid_request(format!(
                "Anthropic `output_config.{key}` is not supported"
            )));
        }
    }
    optional_string(object, "effort")?
        .map(|effort| crate::ReasoningEffort::deserialize(effort.into_deserializer()))
        .transpose()
        .map_err(|err: serde::de::value::Error| {
            AdaptorError::invalid_request(format!("`output_config.effort`: {err}"))
        })
}

/// Re-encoding loses context edits. Only the original Messages body can
/// delegate selective clearing of historical thinking to the seller.
pub fn clears_history(raw: &RawRequest, canonical: &CanonicalExecution) -> bool {
    raw.value()
        .pointer("/context_management/edits")
        .and_then(JsonValue::as_array)
        .is_some_and(|edits| edits.iter().any(|edit| edit["keep"] != "all"))
        && matches!(&canonical.input, Input::Items(items)
            if items.iter().any(|item| matches!(item, InputItem::Reasoning(_))))
}

fn validate_context_management(value: &JsonValue) -> AdaptorResult<()> {
    let object = value.as_object().ok_or_else(|| {
        AdaptorError::invalid_request("`context_management` must be a JSON object")
    })?;
    for edit in optional_array(object, "edits")?.unwrap_or_default() {
        let kind = edit
            .get("type")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| AdaptorError::invalid_request("context edit requires a `type`"))?;
        if !kind.starts_with("clear_thinking_") {
            return Err(AdaptorError::invalid_request(format!(
                "Anthropic context edit `{kind}` is not supported"
            )));
        }
    }
    Ok(())
}

/// A finished call's input is an object here; other protocols take any JSON.
fn tool_input(arguments: &JsonValue) -> AdaptorResult<&JsonValue> {
    match arguments {
        JsonValue::Object(_) => Ok(arguments),
        _ => Err(AdaptorError::invalid_response(
            "tool arguments that are not a JSON object, as Messages needs",
        )),
    }
}

fn output_blocks_json(output: &[OutputItem]) -> AdaptorResult<Vec<JsonValue>> {
    let mut blocks: Vec<JsonValue> = Vec::new();
    let mut before = None;
    for (at, item) in output.iter().enumerate() {
        // Parts of one item on one channel are one block, as when streamed.
        let joins = at > 0 && output[at - 1] == OutputItem::SameItem;
        if let OutputItem::Text { text, channel } = item
            && let same = before.replace(channel) == Some(channel)
            && joins
            && same
            && let Some(last) = blocks.last_mut()
        {
            let field = match channel {
                TextChannel::Reasoning => "thinking",
                TextChannel::Output | TextChannel::Refusal => "text",
            };
            if let JsonValue::String(before) = &mut last[field] {
                before.push_str(text);
            }
            continue;
        }
        match item {
            // Unsigned reasoning becomes a thinking block, as it does when
            // streamed, rather than running into the answer text.
            OutputItem::Text {
                text,
                channel: TextChannel::Reasoning,
            } => blocks.push(json!({"type": "thinking", "thinking": text})),
            OutputItem::Text {
                text,
                channel: TextChannel::Output | TextChannel::Refusal,
            } => blocks.push(json!({"type": "text", "text": text})),
            OutputItem::StructuredJson(value) => {
                blocks.push(json!({"type": "text", "text": json_to_wire_string(value)}))
            }
            // A signed block holds the reasoning text before it.
            OutputItem::Reasoning(ReasoningItem::Messages(block)) => {
                blocks.pop_if(|last| {
                    block["type"] == "thinking"
                        && last["type"] == "thinking"
                        && last.get("signature").is_none()
                });
                blocks.push(block.clone());
            }
            OutputItem::ToolCall {
                id,
                name,
                arguments,
                incomplete: false,
                ..
            } => blocks.push(json!({
                "type": "tool_use",
                "id": id,
                "name": name,
                "input": tool_input(arguments)?,
            })),
            OutputItem::Raw(value) => match value {
                JsonValue::Array(values) => blocks.extend(values.clone()),
                JsonValue::Object(_) => blocks.push(value.clone()),
                _ => blocks.push(json!({"type": "text", "text": json_to_wire_string(value)})),
            },
            OutputItem::Annotation(citation) if is_citation(citation) => {
                if let Some(text) = blocks.last_mut().filter(|last| last["type"] == "text") {
                    match &mut text["citations"] {
                        JsonValue::Array(citations) => citations.push(citation.clone()),
                        none => *none = json!([citation]),
                    }
                }
            }
            // The stop reason tells of an unfinished call.
            OutputItem::ToolCall { .. }
            | OutputItem::SameItem
            | OutputItem::ProviderItem(_)
            | OutputItem::Annotation(_)
            | OutputItem::Reasoning(_)
            | OutputItem::Logprobs(_) => {}
        }
    }
    if blocks.is_empty() {
        blocks.push(json!({"type": "text", "text": ""}));
    }
    Ok(blocks)
}

impl AnthropicMessagesStreamState {
    fn event(&mut self, name: &str, mut data: JsonValue) {
        data["type"] = json!(name);
        self.events
            .push(WireStreamEvent::json(Some(name.to_string()), data));
    }

    fn start(&mut self) {
        if !std::mem::replace(&mut self.started, true) {
            let message = json!({
                "id": self.id,
                "type": "message",
                "role": "assistant",
                "content": [],
                "model": self.model,
                "usage": usage_json(self.usage.unwrap_or_default()),
            });
            let start = attach_hellas(json!({"message": message}), self.provenance.as_ref());
            self.event("message_start", start);
        }
    }

    /// Render `event`, or keep it until the open tool block ends.
    fn render(&mut self, event: OutputEvent) -> AdaptorResult<()> {
        if let OutputEvent::ToolCallStart(start) = &event
            && !self.calls.insert(start.index)
        {
            return Err(AdaptorError::render(format!(
                "duplicate tool call start for index {}",
                start.index
            )));
        }
        let Some(Block::Tool(open)) = self.open else {
            return self.show(event);
        };
        match &event {
            OutputEvent::ToolCallStart(start) => {
                let slot = self.released + self.waiting.len();
                self.slots.insert(start.index, slot);
                self.waiting
                    .push_back(Waiting::Tool(start.index, vec![event]));
            }
            OutputEvent::ToolCallArgumentsDelta(crate::ToolCallArgumentsDelta {
                index, ..
            })
            | OutputEvent::ToolCallEnd(crate::ToolCallEnd { index, .. })
                if *index != open =>
            {
                let entry = match self.slots.get(index) {
                    Some(slot) => self.waiting.get_mut(slot - self.released),
                    None => None,
                };
                let Some(Waiting::Tool(_, events)) = entry else {
                    return Err(not_open(*index));
                };
                events.push(event);
            }
            OutputEvent::TextDelta { .. }
            | OutputEvent::StructuredOutputDelta(_)
            | OutputEvent::TextAnnotation(_)
            | OutputEvent::ReasoningItem(_) => self.waiting.push_back(Waiting::Other(event)),
            _ => {
                let ends = matches!(event, OutputEvent::ToolCallEnd(_));
                self.show(event)?;
                if ends {
                    self.release()?;
                }
            }
        }
        Ok(())
    }

    fn show(&mut self, event: OutputEvent) -> AdaptorResult<()> {
        match event {
            OutputEvent::TextDelta {
                index,
                delta,
                channel,
            } => self.text(
                match channel {
                    TextChannel::Output => Block::Text(index),
                    TextChannel::Refusal => Block::Refusal(index),
                    TextChannel::Reasoning => Block::Thinking(index),
                },
                delta,
            ),
            OutputEvent::StructuredOutputDelta(delta) => {
                self.text(Block::Text(0), structured_delta_string(delta))
            }
            OutputEvent::ReasoningItem(ReasoningItem::Messages(block)) => self.thinking(block),
            OutputEvent::TextAnnotation(citation) if is_citation(&citation) => {
                self.delta(json!({"type": "citations_delta", "citation": citation}))
            }
            // Responses items and annotations, Responses reasoning and log
            // probabilities have no place in this format.
            OutputEvent::ProviderItem(_)
            | OutputEvent::TextPart { .. }
            | OutputEvent::TextAnnotation(_)
            | OutputEvent::ReasoningItem(ReasoningItem::Responses(_))
            | OutputEvent::Logprobs(_) => {}
            // Taken before the message starts.
            OutputEvent::Usage(_) | OutputEvent::Provenance(_) => {}
            OutputEvent::Adaptor(_) => {
                return Err(AdaptorError::unsupported(
                    "Anthropic Messages cannot render adaptor-specific events",
                ));
            }
            OutputEvent::ToolCallStart(start) => {
                let id = start.id.ok_or_else(|| {
                    AdaptorError::render("Anthropic tool call start requires an id")
                })?;
                self.begin(
                    Block::Tool(start.index),
                    json!({"type": "tool_use", "id": id, "name": start.name, "input": {}}),
                );
            }
            OutputEvent::ToolCallArgumentsDelta(delta) => {
                self.require_tool(delta.index)?;
                self.delta(json!({"type": "input_json_delta", "partial_json": delta.delta}));
            }
            OutputEvent::ToolCallEnd(end) => {
                self.require_tool(end.index)?;
                if !end.incomplete {
                    tool_input(&end.arguments)?;
                }
                self.unfinished_call |= end.incomplete;
                self.close();
            }
            OutputEvent::StopSequence(text) => self.stop_sequence = Some(text),
            OutputEvent::Error { message, code } => {
                self.release_all()?;
                self.event(
                    "error",
                    json!({"error": {
                        "type": code.unwrap_or_else(|| "api_error".to_string()),
                        "message": message,
                    }}),
                );
            }
            OutputEvent::Finished { stop_reason, usage } => {
                self.release_all()?;
                self.usage = usage.or(self.usage);
                let stop_reason = delivered_stop(stop_reason, self.unfinished_call);
                let stop = stop_json(stop_reason, self.stop_sequence.as_deref());
                let usage = usage_json(self.usage.unwrap_or_default());
                self.event("message_delta", json!({"delta": stop, "usage": usage}));
                let end = attach_hellas(json!({}), self.provenance.as_ref());
                self.event("message_stop", end);
            }
        }
        Ok(())
    }

    fn require_tool(&self, index: usize) -> AdaptorResult<()> {
        match self.open {
            Some(Block::Tool(open)) if open == index => Ok(()),
            _ => Err(not_open(index)),
        }
    }

    /// Render what waited, up to a call that has not ended.
    fn release(&mut self) -> AdaptorResult<()> {
        while !matches!(self.open, Some(Block::Tool(_)))
            && let Some(waiting) = self.waiting.pop_front()
        {
            self.released += 1;
            match waiting {
                Waiting::Other(event) => self.show(event)?,
                Waiting::Tool(index, events) => {
                    self.slots.remove(&index);
                    for event in events {
                        self.show(event)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// End every block, a call's too if the seller left it open.
    fn release_all(&mut self) -> AdaptorResult<()> {
        self.close();
        while !self.waiting.is_empty() {
            self.release()?;
            self.close();
        }
        Ok(())
    }

    fn begin(&mut self, block: Block, start: JsonValue) {
        self.close();
        self.event(
            "content_block_start",
            json!({"index": self.blocks, "content_block": start}),
        );
        self.blocks += 1;
        self.open = Some(block);
    }

    /// An event of the open block; without one there is nothing to add to.
    fn delta(&mut self, delta: JsonValue) {
        if self.open.is_some() {
            let index = self.blocks - 1;
            self.event(
                "content_block_delta",
                json!({"index": index, "delta": delta}),
            );
        }
    }

    fn close(&mut self) {
        if self.open.take().is_some() {
            let index = self.blocks - 1;
            self.event("content_block_stop", json!({"index": index}));
        }
    }

    fn text(&mut self, block: Block, text: String) {
        let (kind, field) = match block {
            Block::Thinking(_) => ("thinking", "thinking"),
            _ => ("text", "text"),
        };
        if self.open != Some(block) {
            self.begin(block, json!({"type": kind, field: ""}));
        }
        self.delta(json!({"type": format!("{kind}_delta"), field: text}));
    }

    /// A signed thinking block ends the thinking streamed so far with its
    /// signature, or stands alone.
    fn thinking(&mut self, block: JsonValue) {
        match (self.open, block["signature"].as_str()) {
            (Some(Block::Thinking(_)), Some(signature)) => {
                self.delta(json!({"type": "signature_delta", "signature": signature}))
            }
            _ => self.begin(Block::Thinking(0), block),
        }
        self.close();
    }
}

fn not_open(index: usize) -> AdaptorError {
    AdaptorError::render(format!("tool call index {index} is not open"))
}

/// Whether an annotation is a Messages citation: `char_location`,
/// `page_location`, `web_search_result_location` and the like.
pub(crate) fn is_citation(annotation: &JsonValue) -> bool {
    annotation["type"]
        .as_str()
        .is_some_and(|kind| kind.ends_with("_location"))
}

/// `stop_reason`, and `stop_sequence` when the seller named the one it matched.
fn stop_json(stop: StopReason, sequence: Option<&str>) -> JsonMap<String, JsonValue> {
    let mut fields = JsonMap::new();
    match sequence.filter(|_| stop == StopReason::StopSequence) {
        Some(sequence) => {
            fields.insert("stop_reason".into(), json!("stop_sequence"));
            fields.insert("stop_sequence".into(), json!(sequence));
        }
        None => {
            fields.insert("stop_reason".into(), stop_reason_json(stop));
        }
    }
    fields
}

fn usage_json(usage: crate::Usage) -> JsonValue {
    // Messages reports uncached input separately from cache reads and writes.
    let mut input = usage.input_tokens.unwrap_or(0);
    let mut json = json!({"output_tokens": usage.output_tokens.unwrap_or(0)});
    if let Some(read) = usage.cached_input_tokens {
        input = input.saturating_sub(read);
        json["cache_read_input_tokens"] = json!(read);
    }
    if let Some(written) = usage.cache_write_input_tokens {
        input = input.saturating_sub(written);
        json["cache_creation_input_tokens"] = json!(written);
    }
    json["input_tokens"] = json!(input);
    json
}

fn stop_reason_json(stop_reason: StopReason) -> JsonValue {
    let value = match stop_reason {
        StopReason::EndOfText | StopReason::StopSequence | StopReason::Cancelled => "end_turn",
        StopReason::MaxOutputTokens => "max_tokens",
        StopReason::ToolCall => "tool_use",
        StopReason::ContentFilter => "refusal",
    };
    JsonValue::String(value.to_string())
}

fn required_u32(object: &JsonMap<String, JsonValue>, key: &str) -> AdaptorResult<u32> {
    object
        .get(key)
        .and_then(JsonValue::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| AdaptorError::invalid_request(format!("missing or invalid `{key}`")))
}

pub(crate) mod seller;

#[cfg(test)]
mod tests;
