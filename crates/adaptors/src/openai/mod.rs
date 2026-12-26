pub mod audio_speech;
pub mod audio_transcriptions;
pub mod chat_completions;
pub mod completions;
pub mod images;
pub mod responses;

use crate::json::{optional_bool, optional_string, required_string};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};

/// A refusal or failure as the OpenAI APIs report it.
pub fn render_error(status: u16, message: String) -> crate::WireResponse {
    crate::WireResponse::json(status, error_json(message))
}

/// The body of an OpenAI error response.
pub fn error_json(message: impl Into<String>) -> JsonValue {
    json!({ "error": { "message": message.into() } })
}

/// A failed execution as the whole response.
fn failed_response(
    error: crate::ExecutionErrorInfo,
    provenance: Option<&crate::Provenance>,
) -> crate::WireResponse {
    let body = json!({
        "error": {
            "message": error.message,
            "type": "server_error",
            "code": error.code.unwrap_or_else(|| "server_error".to_string()),
        }
    });
    crate::WireResponse::json(500, crate::json::attach_hellas(body, provenance))
}

/// A failure inside a Chat or Completions stream.
fn error_event(message: String, code: Option<String>) -> crate::WireStreamEvent {
    crate::WireStreamEvent::json(None, json!({"error": {"message": message, "code": code}}))
}

/// What ends a Chat or Completions stream.
fn done_event() -> crate::WireStreamEvent {
    crate::WireStreamEvent::text(None, "[DONE]")
}

/// `stop`: one string or several.
fn stop_strings(object: &serde_json::Map<String, JsonValue>) -> crate::AdaptorResult<Vec<String>> {
    match crate::json::present(object, "stop") {
        None => Ok(Vec::new()),
        Some(JsonValue::String(value)) => Ok(vec![value.clone()]),
        Some(JsonValue::Array(values)) => values
            .iter()
            .map(|value| {
                value.as_str().map(ToString::to_string).ok_or_else(|| {
                    crate::AdaptorError::invalid_request("`stop` array entries must be strings")
                })
            })
            .collect(),
        Some(_) => Err(crate::AdaptorError::invalid_request(
            "`stop` must be a string or string array",
        )),
    }
}

/// A rejected request, with the HTTP status it is reported under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestError {
    pub status: u16,
    pub message: String,
}

impl RequestError {
    fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

pub(super) fn project_response_format(value: &JsonValue) -> crate::ResponseFormat {
    match value.get("type").and_then(JsonValue::as_str) {
        Some("text") => crate::ResponseFormat::Text,
        Some("json_object") => crate::ResponseFormat::JsonObject,
        Some("json_schema") => {
            let schema_object = value.get("json_schema").unwrap_or(value);
            crate::ResponseFormat::JsonSchema {
                name: schema_object
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .map(ToString::to_string),
                schema: schema_object
                    .get("schema")
                    .cloned()
                    .unwrap_or_else(|| schema_object.clone()),
                strict: schema_object.get("strict").and_then(JsonValue::as_bool),
            }
        }
        _ => crate::ResponseFormat::Raw(value.clone()),
    }
}

/// The fields a file has in both OpenAI protocols.
fn file_fields(
    file_id: &Option<String>,
    filename: &Option<String>,
    data: &Option<String>,
) -> serde_json::Map<String, JsonValue> {
    [
        ("file_id", file_id),
        ("filename", filename),
        ("file_data", data),
    ]
    .into_iter()
    .filter_map(|(key, value)| Some((key.to_owned(), json!(value.as_ref()?))))
    .collect()
}

/// A tool in either OpenAI protocol; Chat nests a function's fields.
fn project_tool(
    value: &JsonValue,
    namespace: Option<crate::ToolNamespace>,
) -> crate::AdaptorResult<crate::ToolSpec> {
    let object = value
        .as_object()
        .ok_or_else(|| crate::AdaptorError::invalid_request("tool must be a JSON object"))?;
    let kind = required_string(object, "type")?;
    if kind != "function" {
        return Ok(crate::ToolSpec {
            name: object
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or(&kind)
                .to_string(),
            description: optional_string(object, "description")?,
            parameters: value.clone(),
            strict: None,
            kind: crate::ToolKind::BuiltIn(kind),
            namespace,
            cache: None,
            raw: value.clone(),
        });
    }
    let function = value["function"].as_object().unwrap_or(object);
    Ok(crate::ToolSpec {
        name: required_string(function, "name")?,
        description: optional_string(function, "description")?,
        parameters: function
            .get("parameters")
            .cloned()
            .unwrap_or_else(|| json!({"type": "object"})),
        strict: optional_bool(function, "strict")?,
        kind: crate::ToolKind::Function,
        namespace,
        cache: None,
        raw: value.clone(),
    })
}

/// A tool choice in either OpenAI protocol. One that names anything but a
/// function keeps its vendor JSON.
fn project_tool_choice(value: &JsonValue) -> crate::ToolChoice {
    let field = |name: &str| {
        [&value["function"][name], &value[name]]
            .into_iter()
            .find_map(JsonValue::as_str)
            .map(str::to_owned)
    };
    match value.as_str() {
        Some("auto") => crate::ToolChoice::Auto,
        Some("none") => crate::ToolChoice::None,
        Some("required") => crate::ToolChoice::Required,
        _ => match field("name")
            .filter(|_| matches!(value["type"].as_str(), None | Some("function")))
        {
            Some(name) => crate::ToolChoice::Tool {
                name,
                namespace: field("namespace"),
            },
            None => crate::ToolChoice::Raw(value.clone()),
        },
    }
}

/// An optional string field at `pointer`.
pub(super) fn text_field(
    object: &JsonValue,
    pointer: &str,
) -> crate::AdaptorResult<Option<String>> {
    match object.pointer(pointer) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(crate::AdaptorError::invalid_request(format!(
            "`{}` must be a string",
            pointer[1..].replace('/', ".")
        ))),
    }
}

/// A tool choice other than a named tool, in either OpenAI protocol.
pub(super) fn tool_choice_json(
    choice: &crate::ToolChoice,
    own: bool,
) -> crate::AdaptorResult<Option<JsonValue>> {
    match choice {
        crate::ToolChoice::None => Ok(Some(json!("none"))),
        crate::ToolChoice::Required => Ok(Some(json!("required"))),
        crate::ToolChoice::Raw(value) if own => Ok(Some(crate::seller::forwarded(value))),
        crate::ToolChoice::Raw(_) => Err(crate::seller::refused("another protocol's tool choice")),
        crate::ToolChoice::Auto | crate::ToolChoice::Tool { .. } => Ok(None),
    }
}

/// A response format in either OpenAI protocol; Chat nests a JSON schema.
pub(super) fn response_format_json(
    format: &crate::ResponseFormat,
    own: bool,
    chat: bool,
) -> crate::AdaptorResult<JsonValue> {
    Ok(match format {
        crate::ResponseFormat::Text => json!({"type": "text"}),
        crate::ResponseFormat::JsonObject => json!({"type": "json_object"}),
        crate::ResponseFormat::JsonSchema {
            name,
            schema,
            strict,
        } => {
            let schema = json!({
                "name": name.as_deref().unwrap_or("response"), "schema": schema, "strict": strict,
            });
            match chat {
                true => json!({"type": "json_schema", "json_schema": schema}),
                false => {
                    let mut format = schema;
                    format["type"] = json!("json_schema");
                    format
                }
            }
        }
        crate::ResponseFormat::Raw(value) if own => crate::seller::forwarded(value),
        crate::ResponseFormat::Raw(_) => {
            return Err(crate::seller::refused("another protocol's response format"));
        }
    })
}

fn stream_include_usage(object: &serde_json::Map<String, JsonValue>) -> crate::AdaptorResult<bool> {
    let Some(value) = object.get("stream_options") else {
        return Ok(false);
    };
    if value.is_null() {
        return Ok(false);
    }
    let options = value.as_object().ok_or_else(|| {
        crate::AdaptorError::invalid_request("`stream_options` must be a JSON object")
    })?;
    optional_bool(options, "include_usage").map(|value| value.unwrap_or(false))
}

fn token_details(usage: crate::Usage) -> Option<JsonValue> {
    let mut details = serde_json::Map::new();
    if let Some(read) = usage.cached_input_tokens {
        details.insert("cached_tokens".into(), read.into());
    }
    if let Some(written) = usage.cache_write_input_tokens {
        details.insert("cache_write_tokens".into(), written.into());
    }
    (!details.is_empty()).then_some(JsonValue::Object(details))
}

pub(super) fn usage_json(usage: crate::Usage) -> JsonValue {
    let prompt_tokens = usage.input_tokens.unwrap_or(0);
    let completion_tokens = usage.output_tokens.unwrap_or(0);
    let mut json = json!({
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": usage.total_tokens.unwrap_or_else(|| {
            prompt_tokens.saturating_add(completion_tokens)
        }),
    });
    if let Some(details) = token_details(usage) {
        json["prompt_tokens_details"] = details;
    }
    json
}

pub(super) fn finish_reason_json(stop_reason: crate::StopReason) -> JsonValue {
    let value = match stop_reason {
        crate::StopReason::EndOfText
        | crate::StopReason::StopSequence
        | crate::StopReason::Cancelled => "stop",
        crate::StopReason::MaxOutputTokens => "length",
        crate::StopReason::ToolCall => "tool_calls",
        crate::StopReason::ContentFilter => "content_filter",
    };
    JsonValue::String(value.to_string())
}

/// Chat and Responses describe each output token alike.
pub(super) fn logprobs_json(tokens: &[crate::TokenLogprob]) -> JsonValue {
    serde_json::to_value(tokens).expect("log probabilities serialize")
}

/// Log probabilities as a vendor reported them; malformed entries are skipped.
pub(super) fn parse_logprobs(values: &[JsonValue]) -> Vec<crate::TokenLogprob> {
    values
        .iter()
        .filter_map(|value| crate::TokenLogprob::deserialize(value).ok())
        .collect()
}
