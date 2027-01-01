//! Anthropic Messages as a seller's protocol.
use crate::seller::{StreamDecoder, ToolCalls, insert_some, items, push_text, refused};
use crate::{
    AdaptorError, AdaptorResult, CacheBreakpoint, CanonicalExecution, ContentPart, InputItem,
    Message, OutputEvent, ReasoningEffort, ReasoningItem, ResponseFormat, StopReason, TextChannel,
    ToolChoice, ToolKind, Usage,
};
use serde_json::{Map as JsonMap, Value as JsonValue, json};

fn is_system(item: &InputItem) -> bool {
    matches!(item, InputItem::Message(message) if matches!(message.role.as_str(), "system" | "developer"))
}

/// Whether a system entry follows the conversation's first turn, where only
/// `messages[]` can hold it in place.
pub(crate) fn inner_system(canonical: &CanonicalExecution) -> bool {
    items(canonical)
        .iter()
        .skip_while(|item| is_system(item))
        .any(is_system)
}

/// Messages carries no vendor JSON of its own in the canonical form, so a
/// request in any protocol is encoded alike. System entries before the first
/// turn are the top-level `system` blocks; a later one keeps its place in
/// `messages[]`, unless `hoist` (the vendor's [`crate::seller::Quirk::HoistSystem`])
/// moves it, in order, to the end of the `system` blocks.
pub(crate) fn encode(
    canonical: &CanonicalExecution,
    hoist: bool,
) -> AdaptorResult<JsonMap<String, JsonValue>> {
    let sampling = &canonical.sampling;
    if sampling.logprobs || sampling.top_logprobs.is_some() {
        return Err(refused("log probabilities"));
    }
    if sampling.truncation.is_some() {
        return Err(refused("`truncation`"));
    }
    if !matches!(canonical.response_format, None | Some(ResponseFormat::Text)) {
        return Err(refused("a JSON response format"));
    }
    let reasoning = canonical.reasoning.clone().unwrap_or_default();
    if let Some(effort @ (ReasoningEffort::None | ReasoningEffort::Minimal)) = reasoning.effort {
        return Err(refused(&format!("the reasoning effort {effort:?}")));
    }
    let mut turns = Turns::default();
    let mut system: Vec<JsonValue> = canonical
        .instructions
        .iter()
        .map(|text| json!({"type": "text", "text": text}))
        .collect();
    let mut leading = true;
    for item in items(canonical).iter() {
        leading &= is_system(item);
        match item {
            InputItem::Message(Message { name: Some(_), .. }) => {
                return Err(refused("a named message"));
            }
            InputItem::Message(message) if is_system(item) => {
                let mut blocks = Vec::new();
                for part in &message.content {
                    match part {
                        ContentPart::Text { .. } => blocks.push(content_block(part)?),
                        _ => return Err(refused("a non-text system prompt")),
                    }
                }
                if leading || hoist {
                    system.extend(blocks);
                } else {
                    turns.push("system", blocks)?;
                }
            }
            InputItem::Message(message) => {
                let mut blocks = message
                    .content
                    .iter()
                    .map(content_block)
                    .collect::<AdaptorResult<Vec<_>>>()?;
                for call in &message.tool_calls {
                    blocks.push(tool_use(&call.id, &call.name, &call.arguments)?);
                }
                turns.push(&message.role, blocks)?;
            }
            InputItem::ToolCall {
                id,
                name,
                arguments,
                ..
            } => turns.push("assistant", vec![tool_use(id, name, arguments)?])?,
            InputItem::ToolResult {
                call_id,
                output,
                is_error,
            } => {
                let mut result = json!({
                    "type": "tool_result", "tool_use_id": call_id,
                    "content": crate::seller::plain_text(output, "tool result")?,
                });
                if let Some(failed) = is_error {
                    result["is_error"] = json!(failed);
                }
                if let Some(ContentPart::Text { cache, .. }) = output.last() {
                    cached(&mut result, cache);
                }
                turns.push("user", vec![result])?
            }
            InputItem::Reasoning(ReasoningItem::Messages(block)) => {
                turns.push("assistant", vec![crate::seller::forwarded(block)])?
            }
            InputItem::Reasoning(ReasoningItem::Responses(_)) => {
                return Err(refused("a Responses reasoning item"));
            }
            InputItem::Raw(_) => return Err(refused("another protocol's input item")),
        }
    }
    let tools = canonical
        .tools
        .iter()
        .map(|tool| match &tool.kind {
            ToolKind::Function if tool.strict == Some(true) => Err(refused("a strict tool schema")),
            ToolKind::Function => {
                let mut value = json!({"name": tool.name, "input_schema": tool.parameters});
                if let Some(description) = &tool.description {
                    value["description"] = json!(description);
                }
                cached(&mut value, &tool.cache);
                Ok(value)
            }
            ToolKind::BuiltIn(kind) => Err(refused(&format!("the built-in tool `{kind}`"))),
        })
        .collect::<AdaptorResult<Vec<_>>>()?;
    let mut choice = match &canonical.tool_choice {
        ToolChoice::Auto => json!({"type": "auto"}),
        ToolChoice::None => json!({"type": "none"}),
        ToolChoice::Required => json!({"type": "any"}),
        ToolChoice::Tool { name, .. } => json!({"type": "tool", "name": name}),
        ToolChoice::Raw(_) => return Err(refused("another protocol's tool choice")),
    };
    // A request that turns tools off has no calls to keep apart.
    if sampling.parallel_tool_calls == Some(false) && canonical.tool_choice != ToolChoice::None {
        choice["disable_parallel_tool_use"] = json!(true);
    }
    let mut body = JsonMap::new();
    insert_some(
        &mut body,
        [
            ("model", Some(json!(canonical.model.name))),
            (
                "system",
                (!system.is_empty()).then_some(JsonValue::Array(system)),
            ),
            ("messages", Some(JsonValue::Array(turns.messages))),
            (
                "tools",
                (!tools.is_empty()).then_some(JsonValue::Array(tools)),
            ),
            (
                "tool_choice",
                (choice != json!({"type": "auto"})).then_some(choice),
            ),
            ("max_tokens", sampling.max_output_tokens.map(|v| json!(v))),
            ("temperature", sampling.temperature.map(|v| json!(v))),
            ("top_p", sampling.top_p.map(|v| json!(v))),
            (
                "stop_sequences",
                (!sampling.stop.is_empty()).then(|| json!(sampling.stop)),
            ),
            (
                "output_config",
                reasoning.effort.map(|effort| json!({"effort": effort})),
            ),
            (
                "thinking",
                reasoning
                    .budget_tokens
                    .map(|budget| json!({"type": "enabled", "budget_tokens": budget})),
            ),
            ("stream", Some(json!(true))),
        ],
    );
    Ok(body)
}

/// Marks `block` as a cache breakpoint.
fn cached(block: &mut JsonValue, cache: &Option<CacheBreakpoint>) {
    if let Some(cache) = cache {
        block["cache_control"] = json!(cache);
    }
}

/// Alternating turns, consecutive blocks of one role merged into one turn. A
/// `system` turn holds a system entry in its place in the conversation.
#[derive(Default)]
struct Turns {
    messages: Vec<JsonValue>,
}

impl Turns {
    fn push(&mut self, role: &str, blocks: Vec<JsonValue>) -> AdaptorResult<()> {
        if !matches!(role, "user" | "assistant" | "system") {
            return Err(refused(&format!("the `{role}` role")));
        }
        match self.messages.last_mut() {
            Some(last) if last["role"] == role => {
                last["content"].as_array_mut().unwrap().extend(blocks)
            }
            _ => self.messages.push(json!({"role": role, "content": blocks})),
        }
        Ok(())
    }
}

fn content_block(part: &ContentPart) -> AdaptorResult<JsonValue> {
    match part {
        ContentPart::Text { text, cache } => {
            let mut block = json!({"type": "text", "text": text});
            cached(&mut block, cache);
            Ok(block)
        }
        ContentPart::Image {
            detail: Some(detail),
            ..
        } if detail == "low" => Err(refused("an image at low detail")),
        ContentPart::Image {
            data: Some(data),
            media_type,
            ..
        } => Ok(json!({"type": "image", "source": {
            "type": "base64", "media_type": media_type.as_deref().unwrap_or("image/png"),
            "data": data,
        }})),
        ContentPart::Image { uri: Some(uri), .. } => {
            Ok(json!({"type": "image", "source": {"type": "url", "url": uri}}))
        }
        ContentPart::Image { .. } => Err(refused("an image without a source")),
        // Messages has no refusal of its own: a reply's is text, so its replay is.
        ContentPart::Refusal(text) => Ok(json!({"type": "text", "text": text})),
        ContentPart::File { .. } => Err(refused("a file")),
        ContentPart::Json(_) => Err(refused("another protocol's content part")),
    }
}

fn tool_use(id: &str, name: &str, arguments: &JsonValue) -> AdaptorResult<JsonValue> {
    let input = match arguments {
        JsonValue::String(text) => serde_json::from_str(text).unwrap_or(JsonValue::Null),
        other => other.clone(),
    };
    if !input.is_object() {
        return Err(refused("tool arguments that are not a JSON object"));
    }
    Ok(json!({"type": "tool_use", "id": id, "name": name, "input": input}))
}

enum Block {
    /// Whether it had any text, and what the text cites.
    Text {
        spoke: bool,
        citations: Vec<JsonValue>,
    },
    Thinking {
        thinking: String,
        signature: String,
    },
    Redacted(JsonValue),
    /// The input its start gave, if any: usually it follows as deltas.
    Tool(Option<JsonValue>),
}

/// Decodes a Messages stream. Its blocks come one at a time, each ended before
/// the next. It must then give a stop reason and end with `message_stop`: a
/// stream cut short is not an answer.
#[derive(Default)]
pub(crate) struct Decoder {
    sse: crate::SseDecoder,
    open: Option<(u64, Block)>,
    /// The index of the last block begun.
    last: Option<u64>,
    calls: ToolCalls,
    /// The call whose block ended without an input: whether that is an empty
    /// one is told by whether the response went on after it or was cut there.
    unsettled: Option<u64>,
    stop: Option<StopReason>,
    /// Whether a refusal's explanation came: any one of its stops may have it.
    explained: bool,
    stopped: bool,
    usage: Usage,
}

impl Decoder {
    fn usage(&mut self, usage: &JsonValue) {
        // message_delta can update any subset of the cumulative counts.
        for (key, field) in [
            ("input_tokens", &mut self.usage.input_tokens),
            (
                "cache_read_input_tokens",
                &mut self.usage.cached_input_tokens,
            ),
            (
                "cache_creation_input_tokens",
                &mut self.usage.cache_write_input_tokens,
            ),
            ("output_tokens", &mut self.usage.output_tokens),
        ] {
            if let Some(count) = usage[key].as_u64() {
                *field = Some(count);
            }
        }
    }

    /// Begin the block `event` tells of.
    fn begin(&mut self, event: &JsonValue, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        let index = block_index(event)?;
        if self.open.is_some() || self.stop.is_some() || self.last.is_some_and(|last| index <= last)
        {
            return Err(AdaptorError::invalid_response(format!(
                "Messages block {index} began out of turn"
            )));
        }
        self.settle(false, events)?;
        let block = &event["content_block"];
        let text = |key: &str| block[key].as_str().unwrap_or_default();
        let item = item(index);
        let decoded = match text("type") {
            "text" => {
                push_text(events, item, &block["text"], TextChannel::Output);
                Block::Text {
                    spoke: !text("text").is_empty(),
                    citations: block["citations"].as_array().cloned().unwrap_or_default(),
                }
            }
            "thinking" => {
                push_text(events, item, &block["thinking"], TextChannel::Reasoning);
                Block::Thinking {
                    thinking: text("thinking").into(),
                    signature: text("signature").into(),
                }
            }
            "redacted_thinking" => Block::Redacted(block.clone()),
            "tool_use" => {
                let input = match block.get("input") {
                    None => None,
                    Some(JsonValue::Object(fields)) => {
                        (!fields.is_empty()).then(|| block["input"].clone())
                    }
                    _ => return Err(not_an_object()),
                };
                let (id, name) = (block["id"].as_str(), block["name"].as_str());
                self.calls.start(index, id, name, events)?;
                Block::Tool(input)
            }
            other => {
                return Err(AdaptorError::invalid_response(format!(
                    "unsupported Messages block `{other}`"
                )));
            }
        };
        self.last = Some(index);
        self.open = Some((index, decoded));
        Ok(())
    }

    /// Add `event`'s delta to the open block. One of a kind this decoder does
    /// not know adds nothing.
    fn delta(&mut self, event: &JsonValue, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        let index = block_index(event)?;
        let delta = &event["delta"];
        let kind = delta["type"].as_str().unwrap_or_default();
        let text = |key: &str| delta[key].as_str().unwrap_or_default();
        let open = self.open.as_mut().filter(|(open, _)| *open == index);
        match (open.map(|(_, block)| block), kind) {
            (Some(Block::Text { spoke, .. }), "text_delta") => {
                *spoke |= !text("text").is_empty();
                push_text(events, item(index), &delta["text"], TextChannel::Output)
            }
            (Some(Block::Text { citations, .. }), "citations_delta") => {
                citations.push(delta["citation"].clone())
            }
            (Some(Block::Thinking { thinking, .. }), "thinking_delta") => {
                thinking.push_str(text("thinking"));
                push_text(
                    events,
                    item(index),
                    &delta["thinking"],
                    TextChannel::Reasoning,
                );
            }
            (Some(Block::Thinking { signature, .. }), "signature_delta") => {
                signature.push_str(text("signature"))
            }
            (Some(Block::Tool(_)), "input_json_delta") => {
                let json = delta["partial_json"].as_str().ok_or_else(|| {
                    AdaptorError::invalid_response("a Messages input delta that is not a string")
                })?;
                self.calls.arguments(index, json, events)
            }
            (Some(_), kind)
                if !matches!(
                    kind,
                    "text_delta"
                        | "citations_delta"
                        | "thinking_delta"
                        | "signature_delta"
                        | "input_json_delta"
                ) => {}
            _ => {
                return Err(AdaptorError::invalid_response(format!(
                    "Messages `{kind}` for block {index}, which is not open or not of its kind"
                )));
            }
        }
        Ok(())
    }

    /// End the open block, which must be the one `event` names.
    fn close(&mut self, event: &JsonValue, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        let index = block_index(event)?;
        let Some((_, block)) = self.open.take_if(|(open, _)| *open == index) else {
            return Err(AdaptorError::invalid_response(format!(
                "Messages block {index} ended but was not open"
            )));
        };
        match block {
            Block::Thinking {
                thinking,
                signature,
            } => events.push(OutputEvent::ReasoningItem(ReasoningItem::Messages(
                json!({"type": "thinking", "thinking": thinking, "signature": signature}),
            ))),
            Block::Redacted(block) => {
                events.push(OutputEvent::ReasoningItem(ReasoningItem::Messages(block)))
            }
            Block::Tool(input) => {
                let sent = self.calls.sent(index);
                let read = serde_json::from_str::<JsonValue>(sent).ok();
                match (input, read) {
                    (Some(input), Some(read)) if input != read => {
                        return Err(AdaptorError::invalid_response(
                            "a Messages tool call has two inputs",
                        ));
                    }
                    (Some(input), None) if sent.is_empty() => {
                        self.calls.end(index, Some(&input), false, events)
                    }
                    (_, Some(read)) if read.is_object() => {
                        self.calls.end(index, None, false, events)
                    }
                    _ => self.unsettled = Some(index),
                }
            }
            // After the text they describe, whichever came first.
            Block::Text { spoke, citations } if spoke => {
                events.extend(citations.into_iter().map(OutputEvent::TextAnnotation))
            }
            Block::Text { .. } => {}
        }
        Ok(())
    }

    /// End the call that waits to be known empty or `cut` short.
    fn settle(&mut self, cut: bool, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        if let Some(index) = self.unsettled.take() {
            if !cut && !self.calls.sent(index).is_empty() {
                return Err(not_an_object());
            }
            self.calls.end(index, None, cut, events);
        }
        Ok(())
    }

    /// Read why the response stopped.
    fn stop(&mut self, delta: &JsonValue, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        let Some(reason) = delta["stop_reason"].as_str() else {
            return Ok(());
        };
        let stop = match reason {
            "stop_sequence" => StopReason::StopSequence,
            // Cut short like `max_tokens`, by the model's own limit.
            "model_context_window_exceeded" => StopReason::MaxOutputTokens,
            reason => crate::seller::stop_reason(reason, super::stop_reason_json)?,
        };
        if self.open.is_some() || self.stop.is_some_and(|before| before != stop) {
            return Err(AdaptorError::invalid_response(format!(
                "Messages stop reason `{reason}` within a block or after another"
            )));
        }
        if self.stop.replace(stop).is_none() {
            self.settle(crate::seller::cuts(stop), events)?;
            if let Some(sequence) = delta["stop_sequence"].as_str() {
                events.push(OutputEvent::StopSequence(sequence.into()));
            }
        }
        // The vendor's words for declining are not the answer it broke off.
        let words = &delta["stop_details"]["explanation"];
        if stop == StopReason::ContentFilter
            && !self.explained
            && words.as_str().is_some_and(|words| !words.is_empty())
        {
            self.explained = true;
            let after = self.last.map_or(0, |last| last.saturating_add(1));
            push_text(events, item(after), words, TextChannel::Refusal);
        }
        Ok(())
    }

    /// The counts so far, cache included in the input as OpenAI counts it.
    fn total(&self) -> AdaptorResult<Usage> {
        let mut usage = self.usage;
        let cache = [usage.cached_input_tokens, usage.cache_write_input_tokens];
        let Some(input) = usage.input_tokens else {
            if cache.iter().any(Option::is_some) {
                return Err(AdaptorError::invalid_response(
                    "Messages cache usage without input tokens",
                ));
            }
            return Ok(usage);
        };
        let input = cache
            .into_iter()
            .flatten()
            .try_fold(input, u64::checked_add)
            .ok_or_else(|| AdaptorError::invalid_response("Messages input usage overflow"))?;
        usage.input_tokens = Some(input);
        if let Some(output) = usage.output_tokens {
            usage.total_tokens =
                Some(input.checked_add(output).ok_or_else(|| {
                    AdaptorError::invalid_response("Messages total usage overflow")
                })?);
        }
        Ok(usage)
    }
}

/// The index a block event must have.
fn block_index(event: &JsonValue) -> AdaptorResult<u64> {
    event["index"]
        .as_u64()
        .ok_or_else(|| AdaptorError::invalid_response("a Messages block event without an index"))
}

fn item(index: u64) -> usize {
    usize::try_from(index).unwrap_or(usize::MAX)
}

fn not_an_object() -> AdaptorError {
    AdaptorError::invalid_response("a Messages tool input that is not a JSON object")
}

impl StreamDecoder for Decoder {
    fn sse(&mut self) -> &mut crate::SseDecoder {
        &mut self.sse
    }

    fn frame(
        &mut self,
        event: Option<JsonValue>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        let Some(event) = event else { return Ok(()) };
        let kind = event["type"].as_str().unwrap_or_default();
        if self.stopped && (kind.starts_with("message_") || kind.starts_with("content_block_")) {
            return Err(AdaptorError::invalid_response(
                "Messages stream continued after message_stop",
            ));
        }
        match kind {
            "message_start" => {
                self.usage(&event["message"]["usage"]);
                if self.usage.input_tokens.is_some() {
                    events.push(OutputEvent::Usage(self.total()?));
                }
            }
            "message_stop" => self.stopped = true,
            "content_block_start" => self.begin(&event, events)?,
            "content_block_delta" => self.delta(&event, events)?,
            "content_block_stop" => self.close(&event, events)?,
            "message_delta" => {
                self.usage(&event["usage"]);
                self.stop(&event["delta"], events)?;
            }
            "error" => {
                return Err(AdaptorError::invalid_response(format!(
                    "seller error: {}",
                    event["error"]["message"].as_str().unwrap_or("unknown")
                )));
            }
            _ => {}
        }
        Ok(())
    }

    fn end(&mut self, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        let stop_reason = self.stop.ok_or_else(|| {
            AdaptorError::invalid_response("Messages stream ended without a stop")
        })?;
        if !self.stopped || self.open.is_some() {
            return Err(AdaptorError::invalid_response(
                "Messages stream ended before its message did",
            ));
        }
        let usage = self.total()?;
        events.push(OutputEvent::Finished {
            stop_reason,
            usage: Some(usage),
        });
        Ok(())
    }
}
