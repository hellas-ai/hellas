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
        check_fixed(object)?;
        if let ResponsesSettings::Restricted(settings) = &self.settings {
            restricted::check(settings, &body)?;
        }
        Ok(cap)
    }
}

/// Refuses what every stateless Responses request has fixed, whatever its
/// resource allows. The vendor streams the result to the provider's projector
/// in the clear and keeps nothing, and the result may not depend on vendor
/// state outside the signed request: no storage, earlier stored response,
/// conversation, stored prompt or background run. The adaptor forces
/// `stream`, `store` and unobfuscated streams.
#[cfg(feature = "fetch")]
pub fn check_fixed(request: &serde_json::Map<String, Value>) -> Result<(), TemplateError> {
    let set = |value: Option<&Value>| {
        value.is_some_and(|v| !matches!(v, Value::Null | Value::Bool(false)))
    };
    if request
        .get("stream")
        .is_some_and(|v| !matches!(v, Value::Null | Value::Bool(true)))
        || set(request.get("store"))
        || set(request
            .get("stream_options")
            .and_then(|options| options.get("include_obfuscation")))
        || [
            "previous_response_id",
            "conversation",
            "prompt",
            "background",
        ]
        .into_iter()
        .any(|key| set(request.get(key)))
    {
        return Err(TemplateError::Fixed);
    }
    Ok(())
}
