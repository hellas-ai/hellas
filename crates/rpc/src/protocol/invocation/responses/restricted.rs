//! The closed request shapes a restricted resource admits. Function arguments
//! and JSON Schema values are the only opaque values inside an accepted shape.
use super::{ReasoningEffort, ReasoningSummary, ResponseFormat, RestrictedSettings, TemplateError};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Number, Value};
use std::collections::BTreeSet;

/// The fixed fields and the model and cap are checked before this shape.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(rename = "model")]
    _model: IgnoredAny,
    #[serde(rename = "max_output_tokens")]
    _max_output_tokens: IgnoredAny,
    #[serde(default, rename = "stream")]
    _stream: Option<IgnoredAny>,
    #[serde(default, rename = "store")]
    _store: Option<IgnoredAny>,
    #[serde(default, rename = "stream_options")]
    _stream_options: Option<StreamOptions>,
    input: Input,
    #[serde(default, rename = "instructions")]
    _instructions: Option<String>,
    #[serde(default)]
    tools: Option<Vec<Tool>>,
    #[serde(default)]
    tool_choice: Option<ToolChoice>,
    #[serde(default)]
    reasoning: Option<Reasoning>,
    #[serde(default)]
    text: Option<TextOptions>,
    #[serde(default)]
    temperature: Option<Number>,
    #[serde(default)]
    top_p: Option<Number>,
    #[serde(default)]
    top_logprobs: Option<u32>,
    #[serde(default)]
    parallel_tool_calls: Option<bool>,
    #[serde(default)]
    truncation: Option<Truncation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamOptions {
    #[serde(default, rename = "include_obfuscation")]
    _include_obfuscation: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Input {
    Text(#[allow(dead_code)] String),
    Items(Vec<InputItem>),
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum InputItem {
    Message {
        role: String,
        content: MessageContent,
        #[serde(default, rename = "id")]
        _id: Option<String>,
        #[serde(default, rename = "status")]
        _status: Option<ItemStatus>,
    },
    FunctionCall {
        call_id: String,
        name: String,
        #[serde(rename = "arguments")]
        _arguments: String,
        #[serde(default, rename = "id")]
        _id: Option<String>,
        #[serde(default, rename = "status")]
        _status: Option<ItemStatus>,
    },
    FunctionCallOutput {
        call_id: String,
        #[serde(rename = "output")]
        _output: String,
        #[serde(default, rename = "id")]
        _id: Option<String>,
        #[serde(default, rename = "status")]
        _status: Option<ItemStatus>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ItemStatus {
    InProgress,
    Completed,
    Incomplete,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MessageContent {
    Text(#[allow(dead_code)] String),
    Parts(Vec<TextPart>),
}

#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum TextPart {
    #[serde(rename = "input_text")]
    Input {
        #[serde(rename = "text")]
        _text: String,
    },
    #[serde(rename = "output_text")]
    Output {
        #[serde(rename = "text")]
        _text: String,
    },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Tool {
    Function {
        name: String,
        #[serde(default, rename = "description")]
        _description: Option<String>,
        parameters: Value,
        strict: Value,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ToolChoice {
    Mode(#[allow(dead_code)] ToolChoiceMode),
    Function(FunctionChoice),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ToolChoiceMode {
    Auto,
    None,
    Required,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum FunctionChoice {
    Function { name: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reasoning {
    #[serde(default)]
    effort: Option<ReasoningEffort>,
    #[serde(default)]
    summary: Option<ReasoningSummary>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Truncation {
    Auto,
    Disabled,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextOptions {
    format: Format,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Format {
    Text,
    JsonObject,
    JsonSchema {
        name: String,
        #[serde(default, rename = "description")]
        _description: Option<String>,
        schema: Value,
        #[serde(default, rename = "strict")]
        _strict: Option<bool>,
    },
}

/// Decode the request into the closed shapes, then admit only the settings
/// the resource lists. A field or shape outside them is outside the policy;
/// an accepted shape with an invalid value is malformed.
pub(super) fn check(settings: &RestrictedSettings, body: &Value) -> Result<(), TemplateError> {
    let request = Request::deserialize(body).map_err(|_| TemplateError::Settings)?;
    let allowed = |allowed: bool| allowed.then_some(()).ok_or(TemplateError::Settings);
    let function_history = matches!(&request.input, Input::Items(items) if items
        .iter()
        .any(|item| !matches!(item, InputItem::Message { .. })));
    if request.temperature.is_some() {
        allowed(settings.temperature)?;
    }
    if request.top_p.is_some() {
        allowed(settings.top_p)?;
    }
    if request.tools.is_some() || request.tool_choice.is_some() || function_history {
        allowed(settings.tools)?;
    }
    if request.parallel_tool_calls.is_some() {
        allowed(settings.parallel_tool_calls)?;
    }
    if request.truncation == Some(Truncation::Auto) {
        allowed(settings.automatic_truncation)?;
    }
    let effort = request.reasoning.as_ref().and_then(|r| r.effort);
    let summary = request.reasoning.as_ref().and_then(|r| r.summary);
    // An omitted effort is the vendor's default, which the set does not bound.
    if effort.is_none() && !settings.reasoning_efforts.is_empty() {
        return Err(TemplateError::Settings);
    }
    chosen(effort, &settings.reasoning_efforts)?;
    chosen(summary, &settings.reasoning_summaries)?;
    let format = match request.text.as_ref().map(|text| &text.format) {
        None | Some(Format::Text) => ResponseFormat::Text,
        Some(Format::JsonObject) => ResponseFormat::JsonObject,
        Some(Format::JsonSchema { name, schema, .. }) => {
            if name.is_empty() || !schema.is_object() {
                return Err(TemplateError::Malformed);
            }
            ResponseFormat::JsonSchema
        }
    };
    allowed(settings.output_formats.contains(&format))?;
    // Log probabilities are not projected into the transcript.
    if request.top_logprobs.is_some_and(|value| value != 0) {
        return Err(TemplateError::Settings);
    }
    if !within(request.temperature.as_ref(), 2.0) || !within(request.top_p.as_ref(), 1.0) {
        return Err(TemplateError::Malformed);
    }
    valid_input(&request.input)?;
    valid_tools(
        request.tools.as_deref().unwrap_or_default(),
        request.tool_choice.as_ref(),
    )
}

fn chosen<T: Ord>(value: Option<T>, allowed: &BTreeSet<T>) -> Result<(), TemplateError> {
    match value {
        Some(value) if !allowed.contains(&value) => Err(TemplateError::Settings),
        _ => Ok(()),
    }
}

fn within(value: Option<&Number>, maximum: f64) -> bool {
    value.is_none_or(|value| {
        value
            .as_f64()
            .is_some_and(|value| (0.0..=maximum).contains(&value))
    })
}

fn valid_input(input: &Input) -> Result<(), TemplateError> {
    let Input::Items(items) = input else {
        return Ok(());
    };
    for item in items {
        let valid = match item {
            InputItem::Message { role, content, .. } => {
                matches!(role.as_str(), "developer" | "system" | "user" | "assistant")
                    && match content {
                        MessageContent::Text(_) => true,
                        MessageContent::Parts(parts) => {
                            !parts.is_empty()
                                && (role == "assistant"
                                    || parts.iter().all(|p| matches!(p, TextPart::Input { .. })))
                        }
                    }
            }
            InputItem::FunctionCall { call_id, name, .. } => {
                !call_id.is_empty() && !name.is_empty()
            }
            InputItem::FunctionCallOutput { call_id, .. } => !call_id.is_empty(),
        };
        if !valid {
            return Err(TemplateError::Malformed);
        }
    }
    Ok(())
}

fn valid_tools(tools: &[Tool], choice: Option<&ToolChoice>) -> Result<(), TemplateError> {
    let mut names = BTreeSet::new();
    for Tool::Function {
        name,
        parameters,
        strict,
        ..
    } in tools
    {
        if name.is_empty()
            || !matches!(parameters, Value::Object(_) | Value::Null)
            || !matches!(strict, Value::Bool(_) | Value::Null)
            || !names.insert(name.as_str())
        {
            return Err(TemplateError::Malformed);
        }
    }
    match choice {
        Some(ToolChoice::Function(FunctionChoice::Function { name }))
            if !names.contains(name.as_str()) =>
        {
            Err(TemplateError::Malformed)
        }
        _ => Ok(()),
    }
}
