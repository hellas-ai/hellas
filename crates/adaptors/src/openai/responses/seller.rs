//! OpenAI Responses as a seller's protocol. Its stream decoder is
//! [`super::decoder::ResponsesDecoder`].
use super::super::file_fields;
use crate::json::json_to_wire_string;
use crate::seller::{forwarded, image_url, insert_some, items, plain_text, refused};
use crate::{
    AdaptorResult, CanonicalExecution, ContentPart, InputItem, Message, ReasoningItem, ToolChoice,
    ToolKind, ToolSpec,
};
use serde_json::{Map as JsonMap, Value as JsonValue, json};

/// `own`: the request arrived as Responses, so its vendor JSON is Responses'.
pub(crate) fn encode(
    canonical: &CanonicalExecution,
    own: bool,
) -> AdaptorResult<JsonMap<String, JsonValue>> {
    if !canonical.sampling.stop.is_empty() {
        return Err(refused("stop sequences"));
    }
    let reasoning = canonical.reasoning.clone().unwrap_or_default();
    if reasoning.budget_tokens.is_some() {
        return Err(refused("a reasoning token budget"));
    }
    let mut input = Vec::new();
    for item in items(canonical).iter() {
        match item {
            InputItem::Message(message) => message_items(message, own, &mut input)?,
            InputItem::ToolCall {
                id,
                name,
                namespace,
                arguments,
            } => {
                let mut call = function_call(id, name, arguments);
                if let Some(namespace) = namespace {
                    call["namespace"] = json!(namespace);
                }
                input.push(call);
            }
            InputItem::ToolResult {
                call_id, output, ..
            } => input.push(json!({
                "type": "function_call_output", "call_id": call_id,
                "output": plain_text(output, "tool result")?,
            })),
            InputItem::Reasoning(ReasoningItem::Responses(item)) => input.push(forwarded(item)),
            InputItem::Reasoning(ReasoningItem::Messages(_)) => {
                return Err(refused("a Messages thinking block"));
            }
            InputItem::Raw(item) if own => input.push(forwarded(item)),
            InputItem::Raw(_) => return Err(refused("another protocol's input item")),
        }
    }
    let choice = match &canonical.tool_choice {
        ToolChoice::Tool { name, namespace } => {
            let mut choice = json!({"type": "function", "name": name});
            if let Some(namespace) = namespace {
                choice["namespace"] = json!(namespace);
            }
            Some(choice)
        }
        choice => super::super::tool_choice_json(choice, own)?,
    };
    let sampling = &canonical.sampling;
    let mut text = JsonMap::new();
    insert_some(
        &mut text,
        [
            (
                "format",
                canonical
                    .response_format
                    .as_ref()
                    .map(|format| super::super::response_format_json(format, own, false))
                    .transpose()?,
            ),
            ("verbosity", sampling.verbosity.as_ref().map(|v| json!(v))),
        ],
    );
    let mut include = Vec::new();
    if canonical.replayable_reasoning {
        include.push("reasoning.encrypted_content");
    }
    if sampling.logprobs {
        include.push("message.output_text.logprobs");
    }
    include.extend(canonical.include.iter().map(String::as_str));
    let mut options = JsonMap::new();
    insert_some(
        &mut options,
        [
            ("effort", reasoning.effort.map(|v| json!(v))),
            ("summary", reasoning.summary.map(|v| json!(v))),
        ],
    );
    let mut body = JsonMap::new();
    insert_some(
        &mut body,
        [
            ("model", Some(json!(canonical.model.name))),
            (
                "instructions",
                canonical.instructions.as_ref().map(|v| json!(v)),
            ),
            ("input", Some(JsonValue::Array(input))),
            (
                "tools",
                (!canonical.tools.is_empty())
                    .then(|| tools(&canonical.tools, own))
                    .transpose()?,
            ),
            ("tool_choice", choice),
            (
                "text",
                (!text.is_empty()).then_some(JsonValue::Object(text)),
            ),
            (
                "max_output_tokens",
                sampling.max_output_tokens.map(|v| json!(v)),
            ),
            ("temperature", sampling.temperature.map(|v| json!(v))),
            ("top_p", sampling.top_p.map(|v| json!(v))),
            ("top_logprobs", sampling.top_logprobs.map(|v| json!(v))),
            (
                "parallel_tool_calls",
                sampling.parallel_tool_calls.map(|v| json!(v)),
            ),
            ("truncation", sampling.truncation.as_ref().map(|v| json!(v))),
            (
                "reasoning",
                (!options.is_empty()).then_some(JsonValue::Object(options)),
            ),
            ("include", (!include.is_empty()).then(|| json!(include))),
            (
                "prompt_cache_key",
                canonical.cache_key.as_ref().map(|v| json!(v)),
            ),
            ("stream", Some(json!(true))),
            ("store", Some(json!(false))),
        ],
    );
    Ok(body)
}

/// Function tools, each run of tools in one namespace grouped under it.
fn tools(tools: &[ToolSpec], own: bool) -> AdaptorResult<JsonValue> {
    let mut encoded: Vec<JsonValue> = Vec::new();
    for tool in tools {
        let value = match &tool.kind {
            ToolKind::Function => {
                let mut value = if own && tool.namespace.is_none() {
                    forwarded(&tool.raw)
                } else {
                    json!({"type": "function"})
                };
                value["name"] = json!(tool.name);
                value["parameters"] = tool.parameters.clone();
                if let Some(description) = &tool.description {
                    value["description"] = json!(description);
                }
                if let Some(strict) = tool.strict {
                    value["strict"] = json!(strict);
                }
                value
            }
            ToolKind::BuiltIn(_) if own => forwarded(&tool.raw),
            ToolKind::BuiltIn(kind) => return Err(refused(&format!("the built-in tool `{kind}`"))),
        };
        let Some(namespace) = &tool.namespace else {
            encoded.push(value);
            continue;
        };
        match encoded.last_mut() {
            Some(last)
                if last["type"] == "namespace" && last["name"] == namespace.name.as_str() =>
            {
                last["tools"].as_array_mut().unwrap().push(value)
            }
            _ => {
                let mut group =
                    json!({"type": "namespace", "name": namespace.name, "tools": [value]});
                if let Some(description) = &namespace.description {
                    group["description"] = json!(description);
                }
                encoded.push(group);
            }
        }
    }
    Ok(JsonValue::Array(encoded))
}

fn message_items(message: &Message, own: bool, items: &mut Vec<JsonValue>) -> AdaptorResult<()> {
    if message.name.is_some() {
        return Err(refused("a named message"));
    }
    let text_type = if message.role == "assistant" {
        "output_text"
    } else {
        "input_text"
    };
    if !message.content.is_empty() || message.tool_calls.is_empty() {
        let content = message
            .content
            .iter()
            .map(|part| match part {
                ContentPart::Text { text, .. } => Ok(json!({"type": text_type, "text": text})),
                ContentPart::Image {
                    uri,
                    media_type,
                    data,
                    detail,
                } => {
                    let mut image = json!({
                        "type": "input_image", "image_url": image_url(uri, media_type, data)?,
                    });
                    if let Some(detail) = detail {
                        image["detail"] = json!(detail);
                    }
                    Ok(image)
                }
                ContentPart::File {
                    file_id,
                    filename,
                    data,
                    uri,
                } => {
                    let mut file = file_fields(file_id, filename, data);
                    file.insert("type".into(), json!("input_file"));
                    if let Some(uri) = uri {
                        file.insert("file_url".into(), json!(uri));
                    }
                    Ok(JsonValue::Object(file))
                }
                ContentPart::Refusal(text) => Ok(json!({"type": "refusal", "refusal": text})),
                ContentPart::Json(part) if own => Ok(forwarded(part)),
                ContentPart::Json(_) => Err(refused("another protocol's content part")),
            })
            .collect::<AdaptorResult<Vec<_>>>()?;
        items.push(json!({"type": "message", "role": message.role, "content": content}));
    }
    for call in &message.tool_calls {
        items.push(function_call(&call.id, &call.name, &call.arguments));
    }
    Ok(())
}

fn function_call(id: &str, name: &str, arguments: &JsonValue) -> JsonValue {
    json!({
        "type": "function_call", "call_id": id, "name": name,
        "arguments": json_to_wire_string(arguments),
    })
}
