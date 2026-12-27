pub mod decoder;
pub(crate) mod seller;

use serde::Deserialize;
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use std::collections::{BTreeMap, HashMap};

use super::{logprobs_json, project_response_format, project_tool, project_tool_choice};

use crate::{
    AdaptorError, AdaptorResult, CanonicalExecution, ContentPart, ExecutionRequest,
    ExecutionResult, Input, InputItem, Message, ModelRef, OutputEvent, OutputItem, ProviderItem,
    RawRequest, ReasoningItem, ReasoningOptions, RenderContext, SamplingOptions, StopReason,
    TextChannel, ToolCallEnd, ToolCallStart, ToolSpec, Usage, WireAdaptor, WireResponse,
    WireStreamEvent,
    json::{
        attach_hellas, json_to_wire_string, optional_array, optional_bool, optional_f32,
        optional_string, optional_u32, present, required_array, required_string,
        structured_delta_string,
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
    pub include: Vec<String>,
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

/// A response as it is assembled. A buffered response is assembled the same
/// way, and only its events are left out.
#[derive(Clone, Debug, PartialEq)]
pub struct ResponsesStreamState {
    response_id: String,
    message_id: String,
    created_at: i64,
    started: bool,
    usage: Option<Usage>,
    provenance: Option<crate::Provenance>,
    /// The output items by output index, as the client last saw them.
    output: Vec<JsonValue>,
    /// The item that takes text.
    open: Option<OpenItem>,
    /// The seller's item and part that text and what describes it belong to.
    cursor: (usize, usize),
    /// Where each of those parts is, by its type: output index and position.
    parts: HashMap<(usize, &'static str, usize), (usize, usize)>,
    /// Log probabilities that wait for their text, and the part it is of.
    logprobs: ((usize, usize), Vec<JsonValue>),
    /// The output index of each tool call, by its event index.
    calls: BTreeMap<usize, usize>,
    refused: bool,
    sequence_number: u64,
    /// Events not yet returned.
    events: Vec<WireStreamEvent>,
}

/// A message or reasoning item still receiving text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OpenItem {
    output_index: usize,
    /// The index its text events carry, once the first has come.
    source: Option<usize>,
    reasoning: bool,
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
            response_id: context.response_id,
            message_id: context.message_id,
            created_at: context.created_at,
            started: false,
            usage: None,
            provenance: None,
            output: Vec::new(),
            open: None,
            cursor: (0, 0),
            parts: HashMap::new(),
            logprobs: Default::default(),
            calls: BTreeMap::new(),
            refused: false,
            sequence_number: 0,
            events: Vec::new(),
        }
    }

    fn render_response(
        &self,
        request: &Self::ParsedRequest,
        result: ExecutionResult,
        context: RenderContext,
    ) -> AdaptorResult<WireResponse> {
        let mut state = self.initial_state(request, context);
        state.usage = result.usage;
        state.provenance = result.provenance;
        // Each text begins an item, unless it is told to be of the same.
        let mut source = 0;
        let mut same = false;
        for item in result.output {
            match item {
                OutputItem::SameItem => {
                    same = true;
                    continue;
                }
                OutputItem::Text { text, channel } => {
                    let part = if same { state.cursor.1 + 1 } else { 0 };
                    source += usize::from(!same);
                    state.cursor = (source, part);
                    state.text(source, channel, text);
                }
                OutputItem::StructuredJson(value) => {
                    state.text(source, TextChannel::Output, json_to_wire_string(&value))
                }
                OutputItem::Annotation(annotation) => state.annotation(annotation),
                OutputItem::Logprobs(tokens) => state.logprobs(tokens),
                OutputItem::ToolCall {
                    id,
                    name,
                    namespace,
                    incomplete,
                    arguments,
                } => {
                    let index = state.calls.len();
                    state.start_call(ToolCallStart {
                        index,
                        id: Some(id),
                        name,
                    })?;
                    state.end_call(ToolCallEnd {
                        index,
                        arguments,
                        namespace,
                        incomplete,
                    })?;
                }
                OutputItem::Reasoning(ReasoningItem::Responses(item)) => state.reasoning(item),
                OutputItem::Reasoning(ReasoningItem::Messages(_)) => {}
                OutputItem::Raw(item) | OutputItem::ProviderItem(item) => {
                    state.provider_item(ProviderItem::Done(item))?
                }
            }
            same = false;
        }
        if state.output.is_empty() {
            state.text(source, TextChannel::Output, String::new());
        }
        let outcome = match result.error {
            Some(error) => Err((error.message, error.code)),
            None => Ok(result.stop_reason),
        };
        Ok(WireResponse::json(200, state.finish(request, outcome)))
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
        for (name, status) in [
            ("response.created", "queued"),
            ("response.in_progress", "in_progress"),
        ] {
            let response = state.response(request, status);
            state.event(name, json!({"response": response}));
        }
        Ok(std::mem::take(&mut state.events))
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
                index,
                delta,
                channel,
            } => state.text(index, channel, delta),
            OutputEvent::StructuredOutputDelta(delta) => {
                state.text(0, TextChannel::Output, structured_delta_string(delta))
            }
            OutputEvent::ToolCallStart(start) => state.start_call(start)?,
            OutputEvent::ToolCallArgumentsDelta(delta) => {
                state.arguments(delta.index, &delta.delta)?
            }
            OutputEvent::ToolCallEnd(end) => state.end_call(end)?,
            OutputEvent::ProviderItem(item) => state.provider_item(item)?,
            OutputEvent::TextPart { index, part } => state.cursor = (index, part),
            OutputEvent::TextAnnotation(annotation) => state.annotation(annotation),
            OutputEvent::ReasoningItem(ReasoningItem::Responses(item)) => state.reasoning(item),
            // Its thinking text arrived as reasoning deltas; the signed block
            // itself only a Messages client can send back.
            OutputEvent::ReasoningItem(ReasoningItem::Messages(_))
            | OutputEvent::StopSequence(_) => {}
            OutputEvent::Logprobs(tokens) => state.logprobs(tokens),
            OutputEvent::Adaptor(_) => {
                return Err(AdaptorError::unsupported(
                    "OpenAI Responses cannot render another adaptor's signed events",
                ));
            }
            OutputEvent::Usage(usage) => state.usage = Some(usage),
            OutputEvent::Provenance(provenance) => self.attest(state, provenance.into()),
            OutputEvent::Error { message, code } => {
                state.finish(request, Err((message, code)));
            }
            OutputEvent::Finished { usage, stop_reason } => {
                state.usage = usage.or(state.usage);
                state.finish(request, Ok(stop_reason));
            }
        }
        Ok(std::mem::take(&mut state.events))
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
        let include = optional_array(object, "include")?
            .unwrap_or_default()
            .iter()
            .map(|selector| selector.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| AdaptorError::invalid_request("`include` entries must be strings"))?;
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

        canonical.instructions = self.instructions.clone();
        let mut include = self.include.clone();
        let mut included = |name: &str| {
            let asked = include.len();
            include.retain(|selector| selector != name);
            include.len() < asked
        };
        canonical.replayable_reasoning = included("reasoning.encrypted_content");
        canonical.sampling = SamplingOptions {
            max_output_tokens: self.max_output_tokens,
            temperature: self.sampling.temperature,
            top_p: self.sampling.top_p,
            logprobs: included("message.output_text.logprobs"),
            top_logprobs: self.sampling.top_logprobs,
            parallel_tool_calls: self.sampling.parallel_tool_calls,
            truncation: self.sampling.truncation.clone(),
            stop: Vec::new(),
            choices: None,
            verbosity: super::text_field(self.raw.value(), "/text/verbosity")?,
        };
        canonical.include = include;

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
        canonical.previous_response_id = self.previous_response_id.clone();
        canonical.cache_key = super::text_field(self.raw.value(), "/prompt_cache_key")?;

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
            is_error: None,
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

fn project_content_part(value: &JsonValue) -> AdaptorResult<ContentPart> {
    let Some(object) = value.as_object() else {
        return Ok(ContentPart::Json(value.clone()));
    };
    match object.get("type").and_then(JsonValue::as_str) {
        Some("input_text" | "output_text" | "text") => Ok(ContentPart::Text {
            text: required_string(object, "text")?,
            cache: crate::CacheBreakpoint::of(object),
        }),
        Some("input_image" | "image_url") => {
            let source = &value["image_url"];
            let text = |fields: [&JsonValue; 3]| {
                fields
                    .into_iter()
                    .find_map(JsonValue::as_str)
                    .map(str::to_owned)
            };
            // One named otherwise, as by a file id, only its own protocol reads.
            let Some(uri) = text([source, &source["url"], &value["url"]]) else {
                return Ok(ContentPart::Json(value.clone()));
            };
            Ok(ContentPart::Image {
                uri: Some(uri),
                media_type: None,
                data: None,
                detail: text([&value["detail"], &source["detail"], &JsonValue::Null]),
            })
        }
        // Chat nests a file's fields.
        Some("input_file" | "file") => {
            let file = value["file"].as_object().unwrap_or(object);
            Ok(ContentPart::File {
                file_id: optional_string(file, "file_id")?,
                filename: optional_string(file, "filename")?,
                data: optional_string(file, "file_data")?,
                uri: optional_string(file, "file_url")?,
            })
        }
        Some("refusal") => Ok(ContentPart::Refusal(required_string(object, "refusal")?)),
        _ => Ok(ContentPart::Json(value.clone())),
    }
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

impl ResponsesStreamState {
    fn event(&mut self, name: &str, mut data: JsonValue) {
        data["type"] = json!(name);
        data["sequence_number"] = json!(self.sequence_number);
        self.sequence_number += 1;
        self.events
            .push(WireStreamEvent::json(Some(name.to_string()), data));
    }

    /// An event about one output item.
    fn item_event(&mut self, name: &str, output_index: usize, mut data: JsonValue) {
        data["item_id"] = self.output[output_index]["id"].clone();
        data["output_index"] = json!(output_index);
        self.event(name, data);
    }

    /// Begin an item, which ends the one that was taking text.
    fn add(&mut self, item: JsonValue) -> usize {
        self.close("completed");
        let output_index = self.output.len();
        self.event(
            "response.output_item.added",
            json!({"output_index": output_index, "item": item}),
        );
        self.output.push(item);
        output_index
    }

    fn done(&mut self, output_index: usize) {
        let item = self.output[output_index].clone();
        self.event(
            "response.output_item.done",
            json!({"output_index": output_index, "item": item}),
        );
    }

    /// `first` for the response's first item of a type; a later one is told
    /// apart by its output index.
    fn item_id(&self, first: String, kind: &str) -> String {
        match self.output.iter().any(|item| item["type"] == kind) {
            false => first,
            true => format!("{first}_{}", self.output.len()),
        }
    }

    /// The open item for text of one channel from `source`, begun if needed.
    fn open(&mut self, source: usize, reasoning: bool) -> usize {
        if let Some(open) = &mut self.open
            && open.reasoning == reasoning
            && *open.source.get_or_insert(source) == source
        {
            return open.output_index;
        }
        let item = if reasoning {
            let id = self.item_id(format!("{}_reasoning", self.response_id), "reasoning");
            json!({"id": id, "type": "reasoning", "status": "in_progress", "summary": []})
        } else {
            let id = self.item_id(self.message_id.clone(), "message");
            json!({"id": id, "type": "message", "status": "in_progress", "role": "assistant",
                   "content": [], "annotations": []})
        };
        let output_index = self.add(item);
        self.open = Some(OpenItem {
            output_index,
            source: Some(source),
            reasoning,
        });
        output_index
    }

    /// The item's last part and its position, if it is of this type.
    fn last_part(&self, output_index: usize, part: &Part) -> Option<(usize, &JsonValue)> {
        let parts = self.output[output_index][part.list].as_array()?;
        let last = parts.last().filter(|last| last["type"] == part.kind)?;
        Some((parts.len() - 1, last))
    }

    /// Begin a part, which ends the item's last. Returns its position.
    fn begin_part(&mut self, output_index: usize, part: &Part) -> usize {
        self.close_part(output_index);
        let count = self.output[output_index][part.list]
            .as_array()
            .map_or(0, Vec::len);
        let mut value = json!({"type": part.kind, part.field: ""});
        if part.kind == "output_text" {
            value["annotations"] = json!([]);
        }
        self.item_event(
            &format!("response.{}.added", part.event),
            output_index,
            json!({part.index: count, "part": value}),
        );
        if let Some(parts) = self.output[output_index][part.list].as_array_mut() {
            parts.push(value);
        }
        count
    }

    /// The output index and position where text of the seller's current part
    /// goes. A part that ended takes no more text, so a new one is begun.
    fn part(&mut self, part: &Part) -> (usize, usize) {
        let (source, number) = self.cursor;
        let output_index = self.open(source, part.kind == SUMMARY.kind);
        let last = self.last_part(output_index, part);
        let last = last.map(|(position, _)| (output_index, position));
        let key = (source, part.kind, number);
        match self.parts.get(&key) {
            Some(place) if last == Some(*place) => *place,
            _ => {
                let place = (output_index, self.begin_part(output_index, part));
                self.parts.insert(key, place);
                place
            }
        }
    }

    fn text(&mut self, source: usize, channel: TextChannel, delta: String) {
        if self.cursor.0 != source {
            self.cursor = (source, 0);
        }
        self.refused |= channel == TextChannel::Refusal;
        let part = match channel {
            TextChannel::Output => &OUTPUT_TEXT,
            TextChannel::Refusal => &REFUSAL,
            TextChannel::Reasoning => &SUMMARY,
        };
        let logprobs = match &mut self.logprobs {
            (of, tokens) if *of == self.cursor && channel == TextChannel::Output => {
                std::mem::take(tokens)
            }
            _ => Vec::new(),
        };
        let place @ (output_index, index) = self.part(part);
        if let JsonValue::String(text) =
            &mut self.output[output_index][part.list][index][part.field]
        {
            text.push_str(&delta);
        }
        let mut event = json!({part.index: index, "delta": delta});
        if channel == TextChannel::Output {
            event["logprobs"] = json!(logprobs);
            self.describe(place, logprobs);
        }
        self.item_event(
            &format!("response.{}.delta", part.text_event),
            output_index,
            event,
        );
    }

    /// Where the seller's current part of the answer is, if it began.
    fn answer(&self, (source, part): (usize, usize)) -> Option<(usize, usize)> {
        self.parts.get(&(source, OUTPUT_TEXT.kind, part)).copied()
    }

    fn annotation(&mut self, annotation: JsonValue) {
        // A Messages citation names a place in the client's documents, which
        // no Responses annotation does.
        if crate::anthropic::is_citation(&annotation) {
            return;
        }
        let place = self.answer(self.cursor);
        let (output_index, index) = place.unwrap_or_else(|| self.part(&OUTPUT_TEXT));
        let mut position = 0;
        if let JsonValue::Array(annotations) =
            &mut self.output[output_index]["content"][index]["annotations"]
        {
            position = annotations.len();
            annotations.push(annotation.clone());
        }
        self.item_event(
            "response.output_text.annotation.added",
            output_index,
            json!({"content_index": index, "annotation_index": position, "annotation": annotation}),
        );
    }

    /// Log probabilities go out with the text they describe. Those that come
    /// after it are told when its part ends, or with the whole response.
    fn logprobs(&mut self, tokens: Vec<crate::TokenLogprob>) {
        let JsonValue::Array(tokens) = logprobs_json(&tokens) else {
            return;
        };
        if self.logprobs.0 != self.cursor {
            self.settle_logprobs();
            self.logprobs.0 = self.cursor;
        }
        self.logprobs.1.extend(tokens);
        let place = self.answer(self.cursor);
        let open = self.open.map(|open| open.output_index);
        let takes = open.and_then(|open| Some((open, self.last_part(open, &OUTPUT_TEXT)?.0)));
        if place.is_some() && place != takes {
            self.settle_logprobs();
        }
    }

    /// Give waiting log probabilities to the part they describe. Without any
    /// text they say nothing.
    fn settle_logprobs(&mut self) {
        let tokens = std::mem::take(&mut self.logprobs.1);
        if let Some(place) = self.answer(self.logprobs.0) {
            self.describe(place, tokens);
        }
    }

    fn describe(&mut self, (output_index, index): (usize, usize), tokens: Vec<JsonValue>) {
        if tokens.is_empty() {
            return;
        }
        match &mut self.output[output_index]["content"][index]["logprobs"] {
            JsonValue::Array(before) => before.extend(tokens),
            none => *none = JsonValue::Array(tokens),
        }
    }

    /// End the open item's last part, if it has one.
    fn close_part(&mut self, output_index: usize) {
        for part in [&OUTPUT_TEXT, &REFUSAL, &SUMMARY] {
            let Some((index, _)) = self.last_part(output_index, part) else {
                continue;
            };
            let mut event = json!({part.index: index});
            if part.kind == OUTPUT_TEXT.kind {
                if self.answer(self.logprobs.0) == Some((output_index, index)) {
                    self.settle_logprobs();
                }
                event["logprobs"] = match &self.output[output_index][part.list][index]["logprobs"] {
                    JsonValue::Null => json!([]),
                    tokens => tokens.clone(),
                };
            }
            let value = self.output[output_index][part.list][index].clone();
            event[part.field] = value[part.field].clone();
            self.item_event(
                &format!("response.{}.done", part.text_event),
                output_index,
                event,
            );
            self.item_event(
                &format!("response.{}.done", part.event),
                output_index,
                json!({part.index: index, "part": value}),
            );
        }
    }

    /// End the item that was taking text.
    fn close(&mut self, status: &str) {
        if let Some(open) = self.open.take() {
            self.close_part(open.output_index);
            self.output[open.output_index]["status"] = json!(status);
            self.done(open.output_index);
        }
    }

    /// The output index of the item with the vendor's id.
    fn known(&self, id: &JsonValue) -> Option<usize> {
        let same = |item: &JsonValue| id.is_string() && item["id"] == *id;
        self.output.iter().position(same)
    }

    /// A complete reasoning item ends the reasoning streamed so far, or stands
    /// alone. It brings the vendor's own fields, `encrypted_content` included,
    /// so the client can send it back. Text and an id the client already has
    /// from events stay as they were.
    fn reasoning(&mut self, mut item: JsonValue) {
        let known = self.known(&item["id"]);
        let streamed = self
            .open
            .filter(|open| open.reasoning)
            .map(|open| open.output_index);
        let Some(output_index) = known.or(streamed) else {
            let output_index = self.add(item);
            self.done(output_index);
            return;
        };
        let open = streamed == Some(output_index);
        if open {
            self.close_part(output_index);
            self.open = None;
        }
        let before = &mut self.output[output_index];
        let texts = |item: &JsonValue| -> Vec<String> {
            let parts = item["summary"].as_array().into_iter().flatten();
            parts
                .filter_map(|part| part["text"].as_str().map(str::to_owned))
                .collect()
        };
        let summary = texts(before);
        if !summary.concat().is_empty() && summary != texts(&item) {
            item["summary"] = before["summary"].take();
        }
        if self.started {
            item["id"] = before["id"].take();
        }
        *before = item;
        // One that other output followed is done already. What the vendor adds
        // to it only now, the whole response has.
        if open {
            self.done(output_index);
        }
    }

    fn start_call(&mut self, start: ToolCallStart) -> AdaptorResult<()> {
        let id = start
            .id
            .ok_or_else(|| AdaptorError::render("Responses tool call start requires an id"))?;
        if self.calls.contains_key(&start.index) {
            return Err(AdaptorError::render(format!(
                "duplicate tool call start for index {}",
                start.index
            )));
        }
        let output_index = self.add(json!({
            "id": id,
            "type": "function_call",
            "call_id": id,
            "name": start.name,
            "arguments": "",
            "status": "in_progress",
        }));
        self.calls.insert(start.index, output_index);
        Ok(())
    }

    fn call(&self, index: usize) -> AdaptorResult<usize> {
        self.calls
            .get(&index)
            .copied()
            .ok_or_else(|| AdaptorError::render(format!("unknown tool call index {index}")))
    }

    fn arguments(&mut self, index: usize, delta: &str) -> AdaptorResult<()> {
        let output_index = self.call(index)?;
        if let JsonValue::String(arguments) = &mut self.output[output_index]["arguments"] {
            arguments.push_str(delta);
        }
        self.item_event(
            "response.function_call_arguments.delta",
            output_index,
            json!({"delta": delta}),
        );
        Ok(())
    }

    fn end_call(&mut self, end: ToolCallEnd) -> AdaptorResult<()> {
        let output_index = self.call(end.index)?;
        let call = &mut self.output[output_index];
        // The deltas may have spelled the same arguments differently.
        let sent = call["arguments"]
            .as_str()
            .and_then(|sent| serde_json::from_str::<JsonValue>(sent).ok());
        if !end.arguments.is_null() && sent.as_ref() != Some(&end.arguments) {
            call["arguments"] = json!(json_to_wire_string(&end.arguments));
        }
        if let Some(namespace) = end.namespace {
            call["namespace"] = json!(namespace);
        }
        call["status"] = json!(match end.incomplete {
            true => "incomplete",
            false => "completed",
        });
        let arguments = call["arguments"].clone();
        self.item_event(
            "response.function_call_arguments.done",
            output_index,
            json!({"arguments": arguments}),
        );
        self.done(output_index);
        Ok(())
    }

    /// A provider item keeps its own id and JSON; only its output index and its
    /// events' stream positions are this response's.
    fn provider_item(&mut self, item: ProviderItem) -> AdaptorResult<()> {
        match item {
            ProviderItem::Added(item) => {
                if self.known(&item["id"]).is_some() {
                    return Err(AdaptorError::render("provider item added twice"));
                }
                if item["type"] != "reasoning" {
                    self.add(item);
                    return Ok(());
                }
                // Its text follows as reasoning, and the item whole at its end.
                let id = item["id"].clone();
                let output_index = self.add(
                    json!({"id": id, "type": "reasoning", "status": "in_progress", "summary": []}),
                );
                self.open = Some(OpenItem {
                    output_index,
                    source: None,
                    reasoning: true,
                });
            }
            ProviderItem::Done(item) => {
                let output_index = match self.known(&item["id"]) {
                    Some(output_index) => {
                        self.output[output_index] = item;
                        output_index
                    }
                    None => self.add(item),
                };
                self.done(output_index);
            }
            ProviderItem::Event(event) => {
                let output_index = self
                    .known(&event["item_id"])
                    .ok_or_else(|| AdaptorError::render("provider event for an unknown item"))?;
                let name = event["type"]
                    .as_str()
                    .ok_or_else(|| AdaptorError::render("provider event without a type"))?
                    .to_owned();
                self.item_event(&name, output_index, event);
            }
        }
        Ok(())
    }

    /// End the response, as it stopped or as it failed.
    fn finish(
        &mut self,
        request: &ParsedResponseRequest,
        outcome: Result<StopReason, (String, Option<String>)>,
    ) -> JsonValue {
        let incomplete = match &outcome {
            // Responses completes a response that declines to answer; an
            // incomplete one is a client's cue to ask again.
            Ok(StopReason::ContentFilter) if self.refused => None,
            Ok(StopReason::EndOfText | StopReason::StopSequence | StopReason::ToolCall) => None,
            Ok(StopReason::MaxOutputTokens) => Some("max_output_tokens"),
            Ok(StopReason::ContentFilter) => Some("content_filter"),
            Ok(StopReason::Cancelled) => Some("cancelled"),
            Err(_) => Some("failed"),
        };
        let item_status = incomplete.map_or("completed", |_| "incomplete");
        self.close(item_status);
        for item in &mut self.output {
            if item["type"] == "function_call" && item["status"] == "in_progress" {
                item["status"] = json!(item_status);
            }
        }
        let status = if outcome.is_err() {
            "failed"
        } else {
            item_status
        };
        let mut response = self.response(request, status);
        response["output"] = json!(self.output);
        match (outcome, incomplete) {
            (Err((message, code)), _) => {
                response["error"] = json!({
                    "code": code.unwrap_or_else(|| "server_error".to_string()),
                    "message": message,
                })
            }
            (Ok(_), Some(reason)) => response["incomplete_details"] = json!({"reason": reason}),
            (Ok(_), None) => {}
        }
        self.event(&format!("response.{status}"), json!({"response": response}));
        response
    }

    /// The response object, without its output.
    fn response(&self, request: &ParsedResponseRequest, status: &str) -> JsonValue {
        let mut object = json!({
            "id": self.response_id,
            "object": "response",
            "created_at": self.created_at,
            "status": status,
            "model": request.model,
            "output": [],
        });
        if let Some(usage) = self.usage {
            object["usage"] = usage_json(usage);
        }
        if let Some(metadata) = request.raw.value().get("metadata") {
            object["metadata"] = metadata.clone();
        }
        attach_hellas(object, self.provenance.as_ref())
    }
}

/// How one type of text part appears in its item and in events.
struct Part {
    kind: &'static str,
    /// The item's list of parts, and the part's text.
    list: &'static str,
    field: &'static str,
    index: &'static str,
    /// The events of the part, and of its text.
    event: &'static str,
    text_event: &'static str,
}

const OUTPUT_TEXT: Part = Part {
    kind: "output_text",
    list: "content",
    field: "text",
    index: "content_index",
    event: "content_part",
    text_event: "output_text",
};

const REFUSAL: Part = Part {
    kind: "refusal",
    field: "refusal",
    text_event: "refusal",
    ..OUTPUT_TEXT
};

const SUMMARY: Part = Part {
    kind: "summary_text",
    list: "summary",
    field: "text",
    index: "summary_index",
    event: "reasoning_summary_part",
    text_event: "reasoning_summary_text",
};

fn usage_json(usage: Usage) -> JsonValue {
    let mut json = json!({
        "input_tokens": usage.input_tokens.unwrap_or(0),
        "output_tokens": usage.output_tokens.unwrap_or(0),
        "total_tokens": usage.total_tokens.unwrap_or_else(|| {
            usage.input_tokens.unwrap_or(0).saturating_add(usage.output_tokens.unwrap_or(0))
        }),
    });
    if let Some(details) = super::token_details(usage) {
        json["input_tokens_details"] = details;
    }
    json
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Provenance, ToolChoice, ToolKind, WireEventData, seller::StreamDecoder};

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
        assert_eq!(
            completed["response"]["usage"]["input_tokens_details"]["cached_tokens"],
            4352
        );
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
                        ..Default::default()
                    }),
                    stop_reason: StopReason::EndOfText,
                    stop_sequence: None,
                    provenance: Some(Provenance {
                        commitment: Some("aa".repeat(32)),
                        provider: Some("secp256k1:02".into()),
                        transcript: Some("c2lnbmVk".into()),
                        transcript_digest: None,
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
                    stop_sequence: None,
                    provenance: Some(Provenance {
                        commitment: Some("aa".repeat(32)),
                        provider: Some("secp256k1:02".into()),
                        transcript: Some("c2lnbmVk".into()),
                        transcript_digest: None,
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
                        incomplete: false,
                    }],
                    usage: None,
                    stop_reason: StopReason::ToolCall,
                    stop_sequence: None,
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
                            ..Default::default()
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
                            ..Default::default()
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
            OutputEvent::ProviderItem(ProviderItem::Added(
                json!({"type": "reasoning", "id": "rs_1", "summary": []}),
            )),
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
                    stop_sequence: None,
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
        assert_eq!(output[0], reasoning);
        assert_eq!(output[1]["content"][0]["logprobs"], expected_logprobs);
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
