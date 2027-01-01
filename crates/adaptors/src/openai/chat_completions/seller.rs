//! Chat Completions as a seller's protocol.
use super::super::file_fields;
use crate::json::json_to_wire_string;
use crate::seller::{
    StreamDecoder, ToolCalls, consistent_usage, forwarded, image_url, insert_some, items,
    plain_text, push_text, refused, stop_reason,
};
use crate::{
    AdaptorError, AdaptorResult, CanonicalExecution, ContentPart, InputItem, Message, OutputEvent,
    ReasoningItem, StopReason, TextChannel, ToolChoice, ToolKind, Usage,
};
use serde_json::{Map as JsonMap, Value as JsonValue, json};

/// `own`: the request arrived as Chat, so its vendor JSON is Chat's.
pub(crate) fn encode(
    canonical: &CanonicalExecution,
    own: bool,
) -> AdaptorResult<JsonMap<String, JsonValue>> {
    if canonical.sampling.truncation.is_some() {
        return Err(refused("`truncation`"));
    }
    let reasoning = canonical.reasoning.clone().unwrap_or_default();
    if reasoning.budget_tokens.is_some() {
        return Err(refused("a reasoning token budget"));
    }
    let mut messages = Vec::new();
    if let Some(instructions) = &canonical.instructions {
        messages.push(json!({"role": "system", "content": instructions}));
    }
    // Replayed reasoning goes back as the `reasoning_content` of the assistant
    // turn it preceded, the field the seller streamed it in, or else of the
    // one it ended.
    let mut reasoning_text = String::new();
    for item in items(canonical).iter() {
        let assistant = match item {
            InputItem::Message(message) => message.role == "assistant",
            InputItem::ToolCall { .. } | InputItem::Reasoning(_) => true,
            InputItem::ToolResult { .. } | InputItem::Raw(_) => false,
        };
        if !assistant {
            attach_reasoning(&mut messages, &mut reasoning_text)?;
        }
        match item {
            InputItem::Message(message) => {
                let next = message_json(message, own)?;
                match messages.last_mut() {
                    Some(last) if !own && one_turn(last, &next) => join(last, next)?,
                    _ => messages.push(next),
                }
            }
            InputItem::ToolCall {
                id,
                name,
                arguments,
                ..
            } => {
                let call = tool_call_json(id, name, arguments);
                let next = json!({"role": "assistant", "content": null, "tool_calls": [call]});
                // New thinking after an answer starts a turn; between two calls it does not.
                match messages.last_mut() {
                    Some(last)
                        if one_turn(last, &next)
                            && (reasoning_text.is_empty() || last["tool_calls"].is_array()) =>
                    {
                        join(last, next)?
                    }
                    _ => messages.push(next),
                }
            }
            InputItem::ToolResult {
                call_id, output, ..
            } => messages.push(json!({
                "role": "tool", "tool_call_id": call_id,
                "content": plain_text(output, "tool result")?,
            })),
            InputItem::Reasoning(item) => {
                reasoning_text.push_str(&replayed_reasoning(item)?);
                continue;
            }
            InputItem::Raw(message) if own => messages.push(forwarded(message)),
            InputItem::Raw(_) => return Err(refused("another protocol's input item")),
        }
        attach_reasoning(&mut messages, &mut reasoning_text)?;
    }
    attach_reasoning(&mut messages, &mut reasoning_text)?;
    let tools = canonical
        .tools
        .iter()
        .map(|tool| match &tool.kind {
            ToolKind::Function => {
                let mut value = if own {
                    forwarded(&tool.raw)
                } else {
                    json!({"type": "function", "function": {}})
                };
                let function = &mut value["function"];
                function["name"] = json!(tool.name);
                function["parameters"] = tool.parameters.clone();
                if let Some(description) = &tool.description {
                    function["description"] = json!(description);
                }
                if let Some(strict) = tool.strict {
                    function["strict"] = json!(strict);
                }
                Ok(value)
            }
            ToolKind::BuiltIn(_) if own => Ok(forwarded(&tool.raw)),
            ToolKind::BuiltIn(kind) => Err(refused(&format!("the built-in tool `{kind}`"))),
        })
        .collect::<AdaptorResult<Vec<_>>>()?;
    let choice = match &canonical.tool_choice {
        ToolChoice::Auto => None,
        ToolChoice::Tool { name, .. } => {
            Some(json!({"type": "function", "function": {"name": name}}))
        }
        choice => super::super::tool_choice_json(choice, own)?,
    };
    let format = canonical
        .response_format
        .as_ref()
        .map(|format| super::super::response_format_json(format, own, true))
        .transpose()?;
    let sampling = &canonical.sampling;
    let mut body = JsonMap::new();
    insert_some(
        &mut body,
        [
            ("model", Some(json!(canonical.model.name))),
            ("messages", Some(JsonValue::Array(messages))),
            (
                "tools",
                (!tools.is_empty()).then_some(JsonValue::Array(tools)),
            ),
            ("tool_choice", choice),
            ("response_format", format),
            ("max_tokens", sampling.max_output_tokens.map(|v| json!(v))),
            ("temperature", sampling.temperature.map(|v| json!(v))),
            ("top_p", sampling.top_p.map(|v| json!(v))),
            ("logprobs", sampling.logprobs.then_some(json!(true))),
            ("top_logprobs", sampling.top_logprobs.map(|v| json!(v))),
            (
                "parallel_tool_calls",
                sampling.parallel_tool_calls.map(|v| json!(v)),
            ),
            (
                "stop",
                (!sampling.stop.is_empty()).then(|| json!(sampling.stop)),
            ),
            ("reasoning_effort", reasoning.effort.map(|v| json!(v))),
            ("verbosity", sampling.verbosity.as_ref().map(|v| json!(v))),
            (
                "prompt_cache_key",
                canonical.cache_key.as_ref().map(|v| json!(v)),
            ),
            ("stream", Some(json!(true))),
            ("stream_options", Some(json!({"include_usage": true}))),
        ],
    );
    Ok(body)
}

/// Adds `reasoning`, if there is any, to the last message, which must be an
/// assistant's.
fn attach_reasoning(messages: &mut [JsonValue], reasoning: &mut String) -> AdaptorResult<()> {
    if reasoning.is_empty() {
        return Ok(());
    }
    let turn = messages
        .last_mut()
        .filter(|message| message["role"] == "assistant")
        .ok_or_else(|| refused("reasoning without an assistant turn"))?;
    match &mut turn["reasoning_content"] {
        JsonValue::String(text) => text.push_str(reasoning),
        none => *none = json!(reasoning),
    }
    reasoning.clear();
    Ok(())
}

/// Whether two assistant messages are pieces of one turn with calls. Chat
/// takes a turn's results only after all of its calls, so it is one message.
fn one_turn(last: &JsonValue, next: &JsonValue) -> bool {
    [last, next].iter().all(|m| m["role"] == "assistant")
        && [last, next].iter().any(|m| m["tool_calls"].is_array())
}

/// Adds the text and calls of `next` to those of `last`. A Chat message has
/// its text before its calls, so only the order within each is kept.
fn join(last: &mut JsonValue, mut next: JsonValue) -> AdaptorResult<()> {
    if let Some(name) = next.get("name") {
        if last.get("name").is_some_and(|before| before != name) {
            return Err(refused("an assistant turn with two names"));
        }
        last["name"] = name.clone();
    }
    for field in ["content", "tool_calls"] {
        let more = match next[field].take() {
            JsonValue::Null => continue,
            JsonValue::String(text) => vec![json!({"type": "text", "text": text})],
            JsonValue::Array(parts) => parts,
            other => vec![other],
        };
        last[field] = match last[field].take() {
            JsonValue::Null
                if field == "content" && more.len() == 1 && more[0]["type"] == "text" =>
            {
                more[0]["text"].clone()
            }
            JsonValue::Null => JsonValue::Array(more),
            JsonValue::String(text) => {
                let mut parts = vec![json!({"type": "text", "text": text})];
                parts.extend(more);
                JsonValue::Array(parts)
            }
            JsonValue::Array(mut parts) => {
                parts.extend(more);
                JsonValue::Array(parts)
            }
            other => other,
        };
    }
    Ok(())
}

fn message_json(message: &Message, own: bool) -> AdaptorResult<JsonValue> {
    // `system` is the instruction role every Chat seller takes: OpenAI reads
    // it as `developer` on models that have that role, while chat templates
    // that know no `developer` (DS4.1's) refuse the request. A request that
    // arrived as Chat keeps the role its client chose.
    let role = match message.role.as_str() {
        "developer" if !own => "system",
        role => role,
    };
    let mut value = json!({"role": role});
    value["content"] = match message.content.as_slice() {
        [] => JsonValue::Null,
        [ContentPart::Text { text, .. }] => json!(text),
        parts => parts
            .iter()
            .map(|part| match part {
                ContentPart::Text { text, .. } => Ok(json!({"type": "text", "text": text})),
                ContentPart::Image {
                    uri,
                    media_type,
                    data,
                    detail,
                } => {
                    let mut image = json!({"url": image_url(uri, media_type, data)?});
                    if let Some(detail) = detail {
                        image["detail"] = json!(detail);
                    }
                    Ok(json!({"type": "image_url", "image_url": image}))
                }
                ContentPart::File { uri: Some(_), .. } => Err(refused("a file by its URL")),
                ContentPart::File {
                    file_id,
                    filename,
                    data,
                    uri: None,
                } => Ok(json!({"type": "file", "file": file_fields(file_id, filename, data)})),
                ContentPart::Refusal(text) => Ok(json!({"type": "refusal", "refusal": text})),
                ContentPart::Json(part) if own => Ok(forwarded(part)),
                ContentPart::Json(_) => Err(refused("another protocol's content part")),
            })
            .collect::<AdaptorResult<_>>()?,
    };
    if let Some(name) = &message.name {
        value["name"] = json!(name);
    }
    if !message.tool_calls.is_empty() {
        value["tool_calls"] = message
            .tool_calls
            .iter()
            .map(|call| tool_call_json(&call.id, &call.name, &call.arguments))
            .collect();
    }
    Ok(value)
}

/// The readable text of a replayed reasoning item: a Responses item's
/// reasoning text, else its summary, or a Messages `thinking` block's text.
/// Sealed reasoning (`encrypted_content`, `redacted_thinking`) with no text
/// is refused: only its own protocol can read it, and dropping it would
/// change what the model sees.
fn replayed_reasoning(item: &ReasoningItem) -> AdaptorResult<String> {
    let texts = |parts: &JsonValue| -> String {
        parts
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|part| part["text"].as_str())
            .collect()
    };
    let (text, sealed) = match item {
        ReasoningItem::Responses(item) => {
            let text = match texts(&item["content"]) {
                text if text.is_empty() => texts(&item["summary"]),
                text => text,
            };
            (
                text,
                item.get("encrypted_content").is_some_and(|v| !v.is_null()),
            )
        }
        ReasoningItem::Messages(block) => (
            block["thinking"].as_str().unwrap_or("").to_string(),
            block["type"] == "redacted_thinking",
        ),
    };
    if text.is_empty() && sealed {
        return Err(refused("sealed reasoning"));
    }
    Ok(text)
}

fn tool_call_json(id: &str, name: &str, arguments: &JsonValue) -> JsonValue {
    json!({"id": id, "type": "function", "function": {
        "name": name, "arguments": json_to_wire_string(arguments),
    }})
}

/// Chat streams end with a finish reason, optional usage, then `[DONE]`.
#[derive(Default)]
pub(crate) struct Decoder {
    sse: crate::SseDecoder,
    calls: ToolCalls,
    stop: Option<StopReason>,
    /// The model declined to answer, which Chat reports as an ordinary stop
    /// or, where the words were cut, as a length.
    refused: bool,
    done: bool,
    usage: Option<Usage>,
}

impl Decoder {
    /// A chunk may restate any subset of the cumulative counts.
    fn usage(&mut self, usage: &JsonValue) {
        let counts = self.usage.get_or_insert_default();
        for (pointer, field) in [
            ("/prompt_tokens", &mut counts.input_tokens),
            ("/completion_tokens", &mut counts.output_tokens),
            (
                "/prompt_tokens_details/cached_tokens",
                &mut counts.cached_input_tokens,
            ),
            (
                "/prompt_tokens_details/cache_write_tokens",
                &mut counts.cache_write_input_tokens,
            ),
        ] {
            if let Some(count) = usage.pointer(pointer).and_then(JsonValue::as_u64) {
                *field = Some(count);
            }
        }
        // An earlier total does not cover the counts just restated.
        counts.total_tokens = usage["total_tokens"]
            .as_u64()
            .or_else(|| counts.input_tokens?.checked_add(counts.output_tokens?));
    }
}

impl StreamDecoder for Decoder {
    fn sse(&mut self) -> &mut crate::SseDecoder {
        &mut self.sse
    }

    fn frame(
        &mut self,
        chunk: Option<JsonValue>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        let Some(chunk) = chunk else {
            self.done = true;
            return Ok(());
        };
        if self.done {
            return Err(AdaptorError::invalid_response("Chat data after [DONE]"));
        }
        if let Some(error) = chunk.get("error") {
            return Err(AdaptorError::invalid_response(format!(
                "seller error: {}",
                error["message"].as_str().unwrap_or("unknown")
            )));
        }
        if let Some(usage) = chunk.get("usage").filter(|usage| !usage.is_null()) {
            self.usage(usage);
        }
        let choices = chunk["choices"].as_array().map_or(&[][..], Vec::as_slice);
        let Some(choice) = choices.first() else {
            return Ok(());
        };
        if choices.len() > 1 || choice["index"].as_u64().unwrap_or(0) != 0 {
            return Err(AdaptorError::invalid_response(
                "Chat stream with more than one choice",
            ));
        }
        let delta = &choice["delta"];
        // Some vendors repeat an empty choice beside the closing usage. A
        // finished answer takes nothing more.
        if let Some(stop) = self.stop {
            let texts = ["reasoning_content", "content", "refusal"].map(|key| &delta[key]);
            let lists = [&delta["tool_calls"], &choice["logprobs"]["content"]];
            let restated = match choice["finish_reason"].as_str() {
                Some(reason) => super::super::finish_reason_json(stop) == reason,
                None => true,
            };
            if !restated
                || texts
                    .iter()
                    .any(|v| v.as_str().is_some_and(|v| !v.is_empty()))
                || lists
                    .iter()
                    .any(|v| v.as_array().is_some_and(|v| !v.is_empty()))
            {
                return Err(AdaptorError::invalid_response(
                    "Chat choice continued after its finish",
                ));
            }
            return Ok(());
        }
        let reasoning = &delta["reasoning_content"];
        push_text(events, 0, reasoning, TextChannel::Reasoning);
        if let Some(tokens) = choice
            .pointer("/logprobs/content")
            .and_then(JsonValue::as_array)
            && !tokens.is_empty()
        {
            events.push(OutputEvent::Logprobs(super::super::parse_logprobs(tokens)));
        }
        push_text(events, 0, &delta["content"], TextChannel::Output);
        push_text(events, 0, &delta["refusal"], TextChannel::Refusal);
        self.refused |= delta["refusal"]
            .as_str()
            .is_some_and(|text| !text.is_empty());
        for call in delta["tool_calls"].as_array().into_iter().flatten() {
            let key = call["index"].as_u64().unwrap_or(0);
            if !self.calls.contains(key) {
                let name = call.pointer("/function/name").and_then(JsonValue::as_str);
                self.calls.start(key, call["id"].as_str(), name, events)?;
            }
            if let Some(delta) = call
                .pointer("/function/arguments")
                .and_then(JsonValue::as_str)
            {
                self.calls.arguments(key, delta, events);
            }
        }
        if let Some(reason) = choice["finish_reason"].as_str() {
            let stop = stop_reason(reason, super::super::finish_reason_json)?;
            self.calls.end_all(stop, events);
            self.stop = Some(stop);
        }
        Ok(())
    }

    fn end(&mut self, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        let stop_reason = self
            .stop
            .ok_or_else(|| AdaptorError::invalid_response("Chat stream ended without a finish"))?;
        if !self.done {
            return Err(AdaptorError::invalid_response(
                "Chat stream ended without [DONE]",
            ));
        }
        events.push(OutputEvent::Finished {
            stop_reason: match stop_reason {
                // Words that decline tell more than where they broke off.
                StopReason::EndOfText | StopReason::MaxOutputTokens if self.refused => {
                    StopReason::ContentFilter
                }
                stop => stop,
            },
            usage: self.usage.map(consistent_usage),
        });
        Ok(())
    }
}

/// Only usage, an empty choice beside it and `[DONE]` may follow a finish.
#[test]
fn a_finished_choice_takes_no_more_output() {
    let finished = r#"data: {"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":"length"}]}

"#;
    let tail = |chunk: JsonValue| {
        let mut decoder = Decoder::default();
        let mut events = decoder.push(finished.as_bytes())?;
        let rest = format!("data: {chunk}\n\ndata: [DONE]\n\n");
        events.extend(decoder.push(rest.as_bytes())?);
        events.extend(decoder.finish()?);
        Ok::<_, AdaptorError>(events)
    };
    let choice = |delta: JsonValue, reason: JsonValue| {
        json!({"choices": [{"index": 0, "delta": delta, "finish_reason": reason}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 2}})
    };
    for chunk in [
        json!({"choices": [], "usage": {"prompt_tokens": 1, "completion_tokens": 2}}),
        choice(json!({}), json!(null)),
        choice(json!({"role": "assistant", "content": ""}), json!("length")),
    ] {
        let events = tail(chunk.clone()).unwrap_or_else(|error| panic!("{error}: {chunk}"));
        assert!(
            matches!(
                &events[..],
                [
                    OutputEvent::TextDelta { .. },
                    OutputEvent::Finished {
                        stop_reason: StopReason::MaxOutputTokens,
                        usage: Some(Usage {
                            output_tokens: Some(2),
                            ..
                        }),
                    },
                ]
            ),
            "{events:?}"
        );
    }
    let call = json!([{"index": 0, "id": "c", "function": {"name": "f", "arguments": "{}"}}]);
    let mut probable = choice(json!({}), json!(null));
    probable["choices"][0]["logprobs"] = json!({"content": [{"token": "b", "logprob": -1.0}]});
    for chunk in [
        choice(json!({"content": "b"}), json!("stop")),
        choice(json!({"content": "b"}), json!(null)),
        choice(json!({"reasoning_content": "b"}), json!(null)),
        choice(json!({"refusal": "b"}), json!(null)),
        choice(json!({"tool_calls": call}), json!(null)),
        choice(json!({}), json!("stop")),
        probable,
    ] {
        let error = tail(chunk.clone()).unwrap_err().to_string();
        assert!(error.contains("after its finish"), "{error}: {chunk}");
    }
}

#[test]
fn integrity_chat_refusal_survives() {
    let mut decoder = Decoder::default();
    let mut events = decoder.push(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"declined\"},\"finish_reason\":null}]}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n").unwrap();
    events.extend(decoder.finish().unwrap());
    assert!(
        events
            .iter()
            .any(|e| matches!(e, OutputEvent::TextDelta {delta,..} if delta=="declined")),
        "{events:?}"
    );
}
