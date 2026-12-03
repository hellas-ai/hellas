//! Resource limits for the compiled stateless Responses request schema.
//! These checks constrain signed requests; they never rewrite provider input.
//! The adapter still owns complete request decoding and transport preparation.
use super::fetch::TemplateError;
use serde::{Deserialize, Serialize};
#[cfg(feature = "fetch")]
use serde_json::Value;
use std::collections::BTreeSet;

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
        if let ResponsesSettings::Restricted(settings) = &self.settings {
            settings.check(object)?;
        }
        Ok(cap)
    }
}

#[cfg(feature = "fetch")]
impl RestrictedSettings {
    fn check(&self, object: &serde_json::Map<String, Value>) -> Result<(), TemplateError> {
        for (name, allowed) in [
            ("temperature", self.temperature),
            ("top_p", self.top_p),
            ("tools", self.tools),
            ("tool_choice", self.tools),
            ("parallel_tool_calls", self.parallel_tool_calls),
        ] {
            if !allowed && object.contains_key(name) {
                return Err(TemplateError::Settings);
            }
        }
        if !self.tools
            && object
                .get("input")
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    items.iter().any(|item| {
                        matches!(
                            item.get("type").and_then(Value::as_str),
                            Some("function_call" | "function_call_output")
                        )
                    })
                })
        {
            return Err(TemplateError::Settings);
        }
        if let Some(truncation) = object.get("truncation") {
            match truncation.as_str() {
                Some("disabled") => {}
                Some("auto") if self.automatic_truncation => {}
                _ => return Err(TemplateError::Settings),
            }
        }
        let reasoning = object
            .get("reasoning")
            .map(|value| {
                let object = value.as_object().ok_or(TemplateError::Settings)?;
                if object
                    .keys()
                    .any(|key| !matches!(key.as_str(), "effort" | "summary"))
                {
                    return Err(TemplateError::Settings);
                }
                Ok(object)
            })
            .transpose()?;
        let effort = reasoning.and_then(|v| v.get("effort"));
        if effort.is_none() && !self.reasoning_efforts.is_empty() {
            return Err(TemplateError::Settings);
        }
        choice(effort, &self.reasoning_efforts)?;
        choice(
            reasoning.and_then(|v| v.get("summary")),
            &self.reasoning_summaries,
        )?;
        let format = if let Some(text) = object.get("text") {
            let kind = text
                .pointer("/format/type")
                .ok_or(TemplateError::Settings)?;
            serde_json::from_value(kind.clone()).map_err(|_| TemplateError::Settings)?
        } else {
            ResponseFormat::Text
        };
        if !self.output_formats.contains(&format) {
            return Err(TemplateError::Settings);
        }
        Ok(())
    }
}

/// An absent value is allowed; a present one must be in the set.
#[cfg(feature = "fetch")]
fn choice<T: serde::de::DeserializeOwned + Ord>(
    value: Option<&Value>,
    allowed: &BTreeSet<T>,
) -> Result<(), TemplateError> {
    let Some(value) = value else {
        return Ok(());
    };
    let value = serde_json::from_value(value.clone()).map_err(|_| TemplateError::Settings)?;
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(TemplateError::Settings)
    }
}
