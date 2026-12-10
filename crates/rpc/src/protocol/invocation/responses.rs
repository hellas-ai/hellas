//! Resource limits for the stateless Responses request schema: the model,
//! the output cap, the fields every request has fixed, and the settings a
//! restricted resource admits. These checks constrain signed requests; the
//! adaptor forces the fixed transport fields and passes everything else on.
use super::fetch::TemplateError;
use serde::{Deserialize, Serialize};
#[cfg(feature = "fetch")]
use serde_json::Value;
use std::collections::BTreeSet;

#[cfg(feature = "fetch")]
mod restricted;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponsesResource {
    pub model: String,
    pub max_output_tokens: u32,
    pub settings: ResponsesSettings,
}

/// What a request may set besides its model and output cap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponsesSettings {
    /// Any tools, any or no reasoning, any text format, parallel tool calls
    /// and earlier turns. Built-in tools that bill more than tokens follow the
    /// resource's choice.
    Unrestricted(UnrestrictedSettings),
    /// Only the settings listed.
    Restricted(RestrictedSettings),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UnrestrictedSettings {
    pub fee_bearing_tools: FeeBearingTools,
}

/// Whether requests may use built-in tools whose cost to the owner is not
/// only tokens. Refused unless the owner allows them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeeBearingTools {
    #[default]
    Refused,
    Allowed,
}

/// Tool types that are token-priced regardless of their settings. The shell
/// tool is checked separately because its environment determines whether it
/// runs locally or uses a hosted container.
pub const TOKEN_PRICED_TOOLS: &[&str] = &[
    "function",
    "custom",
    "local_shell",
    "apply_patch",
    "computer_use_preview",
    "mcp",
];

/// A fee-bearing built-in tool a request named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeeBearingTool {
    ImageGeneration,
    CodeInterpreter,
    FileSearch,
    WebSearch,
    HostedShell,
    CodeExecution,
    Unrecognised,
}
impl std::fmt::Display for FeeBearingTool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ImageGeneration => "the image_generation tool",
            Self::CodeInterpreter => "the code_interpreter tool",
            Self::FileSearch => "the file_search tool",
            Self::WebSearch => "the web search tool",
            Self::HostedShell => "the shell tool without an explicit local environment",
            Self::CodeExecution => "the code execution tool",
            Self::Unrecognised => "an unrecognised built-in tool",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RestrictedSettings {
    pub temperature: bool,
    pub top_p: bool,
    pub tools: bool,
    pub parallel_tool_calls: bool,
    pub automatic_truncation: bool,
    /// A nonempty set requires an explicit effort in each request: an omitted
    /// effort is the vendor's default, which the set does not bound.
    pub reasoning_efforts: BTreeSet<ReasoningEffort>,
    /// A request may omit the summary, which asks for none.
    pub reasoning_summaries: BTreeSet<ReasoningSummary>,
    pub output_formats: BTreeSet<ResponseFormat>,
}

/// Plain text requests: no sampling, tools, reasoning selection or formats.
impl Default for RestrictedSettings {
    fn default() -> Self {
        Self {
            temperature: false,
            top_p: false,
            tools: false,
            parallel_tool_calls: false,
            automatic_truncation: false,
            reasoning_efforts: BTreeSet::new(),
            reasoning_summaries: BTreeSet::new(),
            output_formats: BTreeSet::from([ResponseFormat::Text]),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    None,
    Minimal,
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningSummary {
    Auto,
    Concise,
    Detailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseFormat {
    Text,
    JsonObject,
    JsonSchema,
}

/// The share of an event limit kept for events a Responses answer streams
/// besides one per output token: the terminal, each tool call's start and
/// end, and carried items' own events (1,024 of the protocol's 32,768).
const STRUCTURE_EVENTS_DIVISOR: u32 = 32;

/// Projected payload one streamed event may use on average: its framing
/// (about 72 bytes), its token text, and that text again where a tool call's
/// end repeats its arguments.
#[cfg(feature = "fetch")]
const EVENT_PAYLOAD_BYTES: u64 = 128;

/// The largest output cap an event limit can carry: a full answer streams up
/// to one event per token plus its structural events.
pub const fn max_output_cap(max_output_events: u32) -> u32 {
    let structural_events = max_output_events / STRUCTURE_EVENTS_DIVISOR;
    max_output_events.saturating_sub(if structural_events == 0 {
        1
    } else {
        structural_events
    })
}

/// The output bounds a Responses admission signs, all derived from its event
/// limit, so an answer that fits the events fits the bytes too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponsesOutput {
    /// Projected event payload bytes (the invocation's `max_output_bytes`).
    pub max_output_bytes: u64,
    pub max_spool_bytes: u64,
    pub max_encoded_result_frame: u32,
}

#[cfg(feature = "fetch")]
impl ResponsesOutput {
    pub fn for_events(
        max_output_events: u32,
    ) -> Result<Self, crate::protocol::value::CanonicalDecodeError> {
        use crate::output::{OutputEvent, StopReason, Usage};
        if max_output_events as usize > crate::fetch::MAX_FETCH_OUTPUT_EVENTS
            || max_output_events < 2
        {
            return Err(super::error(
                "Responses event limit is outside the protocol",
            ));
        }
        let terminal = crate::fetch::encode_fetch_terminal_payload(&OutputEvent::Finished {
            stop_reason: StopReason::MaxOutputTokens,
            usage: Some(Usage {
                input_tokens: Some(u64::MAX),
                output_tokens: Some(u64::MAX),
                total_tokens: Some(u64::MAX),
                cached_input_tokens: Some(u64::MAX),
            }),
        })
        .map_err(|e| super::error(e.to_string()))?;
        let bytes = u64::from(max_output_events) * EVENT_PAYLOAD_BYTES;
        let bounds =
            super::output::fetch_bounds(bytes, u64::from(max_output_events) - 1, &terminal)?;
        if bounds.spool > super::MAX_INVOCATION_BYTES as u64 {
            return Err(super::error(
                "Responses output exceeds the invocation bound",
            ));
        }
        Ok(Self {
            max_output_bytes: bytes,
            max_spool_bytes: bounds.spool,
            max_encoded_result_frame: bounds.frame as u32,
        })
    }
}

impl ResponsesResource {
    pub fn validate(&self) -> Result<(), TemplateError> {
        if self.model.is_empty()
            || self.model.len() > 256
            || self
                .model
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(TemplateError::Model);
        }
        if self.max_output_tokens == 0 {
            return Err(TemplateError::GenerationCap);
        }
        if let ResponsesSettings::Restricted(settings) = &self.settings
            && (settings.output_formats.is_empty()
                || settings.parallel_tool_calls && !settings.tools)
        {
            return Err(TemplateError::Settings);
        }
        Ok(())
    }

    /// Returns the signed output-token reservation bound after checking all limits.
    #[cfg(feature = "fetch")]
    pub fn matches(&self, bytes: &[u8]) -> Result<u64, TemplateError> {
        self.validate()?;
        if bytes.len() > crate::fetch::MAX_FETCH_REQUEST_BODY_BYTES {
            return Err(TemplateError::Malformed);
        }
        let body = crate::json::unique_json(bytes).map_err(|_| TemplateError::Malformed)?;
        let object = body.as_object().ok_or(TemplateError::Malformed)?;
        if object.get("model").and_then(Value::as_str) != Some(self.model.as_str()) {
            return Err(TemplateError::Model);
        }
        let cap = object
            .get("max_output_tokens")
            .and_then(Value::as_u64)
            .ok_or(TemplateError::GenerationCap)?;
        if cap == 0 || cap > u64::from(self.max_output_tokens) {
            return Err(TemplateError::GenerationCap);
        }
        check_fixed(object, Transport::Forced).map_err(TemplateError::Fixed)?;
        match &self.settings {
            ResponsesSettings::Restricted(settings) => restricted::check(settings, &body)?,
            ResponsesSettings::Unrestricted(settings) => settings.check_tools(object)?,
        }
        Ok(cap)
    }
}

/// A field every stateless Responses request has fixed, whatever its resource
/// allows. The result is streamed and depends only on the signed request, and
/// a recipient spends tokens from the owner's vendor account and nothing else:
/// it cannot reach state the account holds, raise the price per token, or tag
/// the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum Fixed {
    #[error("request must stream its response unobfuscated")]
    Unstreamed,
    #[error("request must not let the vendor store the response")]
    Stored,
    #[error(
        "request uses a stored response, conversation, prompt, item or background run of the owner's vendor account"
    )]
    StoredState,
    #[error(
        "request refers to a file, vector store, container or connector held by the owner's vendor account"
    )]
    AccountState,
    #[error("request asks for a service tier other than the account's default")]
    ServiceTier,
    #[error("request tags the owner's vendor account with metadata, a user or a safety identifier")]
    AccountTag,
}

/// Keys that name state held by the owner's vendor account, refused wherever
/// they occur in a request: files, vector stores, containers and connectors. A string
/// `container` names an existing container; an `item_reference` names a
/// stored item.
pub const ACCOUNT_REFERENCE_KEYS: &[&str] = &[
    "file_id",
    "file_ids",
    "vector_store_ids",
    "container_id",
    "connector_id",
];

/// Walks the whole request, except the caller's own JSON Schemas (a function
/// tool's `parameters`, a format's `schema`), whose property names are not
/// vendor fields.
#[cfg(feature = "fetch")]
fn refers_to_account(value: &Value) -> Result<(), Fixed> {
    match value {
        Value::Object(object) => {
            if object.get("type").and_then(Value::as_str) == Some("item_reference") {
                return Err(Fixed::StoredState);
            }
            for (key, value) in object {
                let set = !matches!(value, Value::Null | Value::Bool(false))
                    && value.as_array().is_none_or(|items| !items.is_empty());
                if set
                    && (ACCOUNT_REFERENCE_KEYS.contains(&key.as_str())
                        || key == "container" && value.is_string())
                {
                    return Err(Fixed::AccountState);
                }
                if !matches!(key.as_str(), "parameters" | "schema") {
                    refers_to_account(value)?;
                }
            }
            Ok(())
        }
        Value::Array(items) => items.iter().try_for_each(refers_to_account),
        _ => Ok(()),
    }
}

/// How a request reaches the vendor, which decides what must already be
/// neutral in the signed bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// The Responses adaptor applies [`force`] before sending.
    Forced,
    /// The signed bytes are sent as they are (an HTTP resource).
    AsSigned,
}

#[cfg(feature = "fetch")]
impl UnrestrictedSettings {
    /// Refuses a fee-bearing built-in tool unless the resource allows them,
    /// wherever the request declares tools: its `tools`, and the `tools` of
    /// an `additional_tools` input item, with namespaces opened.
    pub fn check_tools(
        &self,
        request: &serde_json::Map<String, Value>,
    ) -> Result<(), TemplateError> {
        if self.fee_bearing_tools == FeeBearingTools::Allowed {
            return Ok(());
        }
        let added = request
            .get("input")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|item| item.get("type").and_then(Value::as_str) == Some("additional_tools"))
            .filter_map(|item| item.get("tools").and_then(Value::as_array));
        for tools in request
            .get("tools")
            .and_then(Value::as_array)
            .into_iter()
            .chain(added)
        {
            check_tools(tools)?;
        }
        Ok(())
    }
}

/// A `namespace` groups tools under a name and bills nothing itself; the
/// tools inside it are checked like any others.
#[cfg(feature = "fetch")]
fn check_tools(tools: &[Value]) -> Result<(), TemplateError> {
    for tool in tools {
        let kind = tool.get("type").and_then(Value::as_str).unwrap_or_default();
        if kind == "namespace" {
            check_tools(
                tool.get("tools")
                    .and_then(Value::as_array)
                    .map_or(&[], Vec::as_slice),
            )?;
            continue;
        }
        let fee = match kind {
            "shell"
                if tool.pointer("/environment/type").and_then(Value::as_str) == Some("local") =>
            {
                continue;
            }
            "shell" => FeeBearingTool::HostedShell,
            "web_search" | "web_search_preview" => FeeBearingTool::WebSearch,
            "image_generation" => FeeBearingTool::ImageGeneration,
            "code_interpreter" => FeeBearingTool::CodeInterpreter,
            "file_search" => FeeBearingTool::FileSearch,
            kind if TOKEN_PRICED_TOOLS.contains(&kind) => continue,
            _ => FeeBearingTool::Unrecognised,
        };
        return Err(TemplateError::FeeBearingTool(fee));
    }
    Ok(())
}

/// Refuses the fields every Responses-shaped request has fixed (see
/// [`Fixed`]). Fields that [`force`] neutralises are refused only when the
/// request is sent as signed.
#[cfg(feature = "fetch")]
pub fn check_fixed(
    request: &serde_json::Map<String, Value>,
    transport: Transport,
) -> Result<(), Fixed> {
    let set = |value: Option<&Value>| {
        value.is_some_and(|v| !matches!(v, Value::Null | Value::Bool(false)))
    };
    if transport == Transport::Forced
        && (request
            .get("stream")
            .is_some_and(|v| !matches!(v, Value::Null | Value::Bool(true)))
            || set(request
                .get("stream_options")
                .and_then(|options| options.get("include_obfuscation"))))
    {
        return Err(Fixed::Unstreamed);
    }
    let stored = match transport {
        Transport::Forced => set(request.get("store")),
        Transport::AsSigned => request.get("store") != Some(&Value::Bool(false)),
    };
    if stored {
        return Err(Fixed::Stored);
    }
    if [
        "previous_response_id",
        "conversation",
        "prompt",
        "background",
    ]
    .into_iter()
    .any(|key| set(request.get(key)))
    {
        return Err(Fixed::StoredState);
    }
    refers_to_account(&Value::Object(request.clone()))?;
    if transport == Transport::AsSigned
        && request.get("service_tier").is_some_and(|tier| {
            !tier.is_null() && !matches!(tier.as_str(), Some("auto" | "default"))
        })
    {
        return Err(Fixed::ServiceTier);
    }
    // A client's `client_metadata` describes the client itself (its name and
    // installation) and names nothing the account holds; it passes.
    if ["metadata", "user", "safety_identifier"]
        .into_iter()
        .any(|key| request.get(key).is_some_and(|v| !v.is_null()))
    {
        return Err(Fixed::AccountTag);
    }
    Ok(())
}

/// The neutral values the Responses adaptor sends whatever the request says:
/// a streamed, unobfuscated, unstored response at the account's default
/// service tier.
#[cfg(feature = "fetch")]
pub fn force(request: &mut serde_json::Map<String, Value>) {
    request.insert("stream".into(), Value::Bool(true));
    request.insert("store".into(), Value::Bool(false));
    request.insert(
        "stream_options".into(),
        serde_json::json!({"include_obfuscation": false}),
    );
    request.remove("service_tier");
}
