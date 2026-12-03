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

/// Resource identity and request limits committed by a shared paid offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedResponses {
    #[serde(with = "resource_id")]
    pub resource: hellas_auth::authority::ResourceId,
    pub terms: ResponsesResource,
}

// One canonical spelling survives the internally tagged admission's serde buffer.
mod resource_id {
    use hellas_auth::authority::ResourceId;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &ResourceId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(id)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ResourceId, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = hellas_auth::hex::parse_lower::<32>(&text).map_err(serde::de::Error::custom)?;
        Ok(ResourceId(hellas_auth::Digest::from_bytes(bytes)))
    }
}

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
    /// Any tools, built-in vendor tools included, any or no reasoning, any
    /// text format, parallel tool calls and earlier turns.
    Unrestricted,
    /// Only the settings listed.
    Restricted(RestrictedSettings),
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
        if let ResponsesSettings::Restricted(settings) = &self.settings {
            restricted::check(settings, &body)?;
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
    #[error("request uses a built-in tool whose cost to the owner is not metered")]
    RefusedTool,
    #[error("request asks for a service tier other than the account's default")]
    ServiceTier,
    #[error("request tags the owner's vendor account with metadata, a user or a safety identifier")]
    AccountTag,
}

/// Built-in tool types refused even when settings are unrestricted, because
/// they bill the owner in ways input and output tokens do not meter. Empty
/// until the owner decides on image generation and code-interpreter
/// containers; web search stays allowed and its input tokens are metered.
pub const REFUSED_BUILT_IN_TOOLS: &[&str] = &[];

/// How a request reaches the vendor, which decides what must already be
/// neutral in the signed bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// The Responses adaptor applies [`force`] before sending.
    Forced,
    /// The signed bytes are sent as they are (an HTTP resource).
    AsSigned,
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
    let items = |key: &str| {
        request
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    let kind = |value: &Value| value.get("type").and_then(Value::as_str).map(str::to_owned);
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
        || items("input").any(|item| kind(item).as_deref() == Some("item_reference"))
    {
        return Err(Fixed::StoredState);
    }
    if items("input")
        .flat_map(|item| {
            item.get("content")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .any(|part| set(part.get("file_id")))
    {
        return Err(Fixed::AccountState);
    }
    for tool in items("tools") {
        let kind = kind(tool);
        let container = tool.get("container");
        let account_state = match kind.as_deref() {
            Some("file_search") => true,
            Some("code_interpreter") => {
                container.is_some_and(Value::is_string)
                    || container
                        .and_then(|c| c.get("file_ids"))
                        .and_then(Value::as_array)
                        .is_some_and(|ids| !ids.is_empty())
            }
            Some("mcp") => set(tool.get("connector_id")),
            _ => false,
        };
        if account_state {
            return Err(Fixed::AccountState);
        }
        if kind.is_some_and(|kind| REFUSED_BUILT_IN_TOOLS.contains(&kind.as_str())) {
            return Err(Fixed::RefusedTool);
        }
    }
    if transport == Transport::AsSigned
        && request.get("service_tier").is_some_and(|tier| {
            !tier.is_null() && !matches!(tier.as_str(), Some("auto" | "default"))
        })
    {
        return Err(Fixed::ServiceTier);
    }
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
