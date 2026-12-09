//! An operator's HTTP template, with TLS terms when its origin is HTTPS.
//! Repair belongs to the signing client; a provider only compares the already
//! signed request with these terms.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hellas_rpc::http_fetch::HttpFetchRequest;
use hellas_rpc::{HttpTemplate, HttpTls};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub use crate::model::http_usage::Dialect;
use hellas_rpc::protocol::invocation::fetch::TemplateError;
use hellas_rpc::protocol::invocation::responses::{
    FeeBearingTool, Transport, UnrestrictedSettings, check_fixed,
};

/// A way a vendor departs from its dialect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Quirk {
    /// The vendor refuses tool namespaces.
    NoNamespaces,
}

/// Exact model identifiers allowed on one existing path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathModelPolicy {
    pub path: String,
    pub models: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpResource {
    pub origin: String,
    pub paths: Vec<String>,
    /// Exact serialized queries required on listed paths. Other paths are query-free.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub queries: BTreeMap<String, Vec<String>>,
    pub methods: Vec<String>,
    /// Consent metadata: at least one allowed request uses a provider credential.
    pub account_backed: bool,
    /// Present exactly when the origin is HTTPS. A plain HTTP origin must be
    /// one of its provider's `plain_http_hosts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<HttpTls>,
    pub dialect: Dialect,
    /// Where the vendor departs from its dialect, for buyers that encode
    /// requests in it.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub quirks: BTreeSet<Quirk>,
    pub max_output_tokens: u64,
    pub max_response_bytes: u32,
    /// Unlisted paths retain their existing unrestricted model behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_policy: Option<Vec<PathModelPolicy>>,
}
impl HttpResource {
    /// The route terms a paid offer for this resource binds.
    pub fn template(&self) -> HttpTemplate {
        HttpTemplate {
            origin: self.origin.clone(),
            paths: self.paths.clone(),
            queries: self.queries.clone(),
            methods: self.methods.clone(),
            tls: self.tls.clone(),
            max_response_bytes: self.max_response_bytes,
        }
    }
    pub fn validate(&self) -> Result<(), TemplateError> {
        self.template().validate()?;
        if let Some(policies) = &self.model_policy {
            let mut paths = std::collections::BTreeSet::new();
            if policies.is_empty() || policies.len() > 32 {
                return Err(TemplateError::Model);
            }
            for policy in policies {
                let mut models = std::collections::BTreeSet::new();
                if !self.paths.contains(&policy.path)
                    || !paths.insert(&policy.path)
                    || policy.models.is_empty()
                    || policy.models.len() > 128
                    || policy
                        .models
                        .iter()
                        .any(|model| model.is_empty() || model.len() > 256 || !models.insert(model))
                {
                    return Err(TemplateError::Model);
                }
            }
        }
        if self.dialect != Dialect::None && self.max_output_tokens == 0 {
            return Err(TemplateError::GenerationCap);
        }
        Ok(())
    }
    pub fn matches(&self, request: &HttpFetchRequest) -> Result<u64, TemplateError> {
        let template = self.template();
        let listed = template.matches(request)?.to_owned();
        // A metered request cannot pick a smaller response cap: cutting the
        // response short would hide the usage of work the vendor already did.
        if self.dialect != Dialect::None && request.max_response_bytes != self.max_response_bytes {
            return Err(TemplateError::ResponseCap);
        }
        let policy = self
            .model_policy
            .as_ref()
            .and_then(|policies| policies.iter().find(|p| p.path == listed));
        if policy.is_none()
            && (self.dialect == Dialect::None
                || (request.body_base64.is_empty()
                    && matches!(request.method.as_str(), "GET" | "HEAD")))
        {
            return Ok(0);
        }
        let body = request.body()?;
        let encoding = request_encoding(request)?;
        let decoded = crate::model::http_usage::decode_request_body(encoding, &body)
            .map_err(|_| TemplateError::Malformed)?;
        let body: Value =
            hellas_rpc::json::unique_json(&decoded).map_err(|_| TemplateError::Malformed)?;
        if let Some(policy) = policy {
            let model = crate::model::http_usage::request_model(&body)
                .map_err(|_| TemplateError::Model)?
                .ok_or(TemplateError::Model)?;
            if !policy.models.iter().any(|allowed| allowed == model) {
                return Err(TemplateError::Model);
            }
        }
        // A Responses body goes to the vendor as signed, so its fixed fields
        // must already be neutral.
        if self.dialect == Dialect::OpenaiResponses {
            let object = body.as_object().ok_or(TemplateError::Malformed)?;
            check_fixed(object, Transport::AsSigned).map_err(TemplateError::Fixed)?;
            UnrestrictedSettings::default().check_tools(object)?;
        }
        if self.dialect == Dialect::AnthropicMessages {
            let object = body.as_object().ok_or(TemplateError::Malformed)?;
            check_messages_tools(object)?;
        }
        if self.dialect == Dialect::None {
            Ok(0)
        } else {
            self.generation_cap(&body)
        }
    }
    fn generation_cap(&self, body: &Value) -> Result<u64, TemplateError> {
        let object = body.as_object().ok_or(TemplateError::Malformed)?;
        if object.get("n").is_some_and(|n| n.as_u64() != Some(1)) {
            return Err(TemplateError::GenerationCap);
        }
        let Some(field) = self.dialect.cap_field() else {
            return Ok(0);
        };
        let cap = if self.dialect == Dialect::OpenaiChat
            && object.contains_key("max_completion_tokens")
        {
            let cap = object["max_completion_tokens"]
                .as_u64()
                .ok_or(TemplateError::GenerationCap)?;
            if object.get(field).is_some_and(|v| v.as_u64() != Some(cap)) {
                return Err(TemplateError::GenerationCap);
            }
            cap
        } else {
            object
                .get(field)
                .and_then(Value::as_u64)
                .ok_or(TemplateError::GenerationCap)?
        };
        if cap == 0 || cap > self.max_output_tokens {
            return Err(TemplateError::GenerationCap);
        }
        if let Some(stream) = object.get("stream") {
            let stream = stream.as_bool().ok_or(TemplateError::StreamUsage)?;
            if stream
                && self.dialect == Dialect::OpenaiChat
                && body
                    .pointer("/stream_options/include_usage")
                    .and_then(Value::as_bool)
                    != Some(true)
            {
                return Err(TemplateError::StreamUsage);
            }
        }
        Ok(cap)
    }
    /// Called before signing only. Explicit excessive caps are refused, never
    /// silently reduced. An invalid body or stream_options cannot be repaired.
    pub fn prepare(&self, request: &mut HttpFetchRequest) -> Result<u64, TemplateError> {
        let Some(field) = self.dialect.cap_field() else {
            return self.matches(request);
        };
        if request.body()?.is_empty() && matches!(request.method.as_str(), "GET" | "HEAD") {
            return self.matches(request);
        }
        let raw = request.body()?;
        let decoded =
            crate::model::http_usage::decode_request_body(request_encoding(request)?, &raw)
                .map_err(|_| TemplateError::Malformed)?;
        let mut body: Value =
            hellas_rpc::json::unique_json(&decoded).map_err(|_| TemplateError::Malformed)?;
        let object = body.as_object_mut().ok_or(TemplateError::Malformed)?;
        if !(object.contains_key(field)
            || self.dialect == Dialect::OpenaiChat && object.contains_key("max_completion_tokens"))
        {
            object.insert(field.into(), self.max_output_tokens.into());
        }
        // A Responses body is forwarded as signed; it must say it is not stored.
        if self.dialect == Dialect::OpenaiResponses {
            object.entry("store").or_insert(Value::Bool(false));
        }
        if object.get("stream").and_then(Value::as_bool) == Some(true)
            && self.dialect == Dialect::OpenaiChat
        {
            let options = object
                .entry("stream_options")
                .or_insert_with(|| serde_json::json!({}));
            options
                .as_object_mut()
                .ok_or(TemplateError::StreamUsage)?
                .insert("include_usage".into(), true.into());
        }
        let cap = self.generation_cap(&body)?;
        let mut candidate = request.clone();
        candidate
            .headers
            .retain(|(name, _)| name != "content-encoding");
        candidate.body_base64 =
            STANDARD.encode(serde_json::to_vec(&body).map_err(|_| TemplateError::Malformed)?);
        self.matches(&candidate)?;
        *request = candidate;
        Ok(cap)
    }
}

/// Refuses a Messages server tool that bills the owner more than tokens, and
/// any tool type not known to be token-priced. Tools without a type are the
/// caller's own; the versioned Anthropic-defined client tools run on the
/// caller's side.
fn check_messages_tools(request: &serde_json::Map<String, Value>) -> Result<(), TemplateError> {
    const TOKEN_PRICED: &[&str] = &[
        "bash_",
        "text_editor_",
        "computer_",
        "memory_",
        "web_fetch_",
    ];
    for tool in request
        .get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let fee = match tool.get("type").and_then(Value::as_str) {
            None | Some("custom") => continue,
            Some(kind) if TOKEN_PRICED.iter().any(|p| kind.starts_with(p)) => continue,
            Some(kind) if kind.starts_with("web_search_") => FeeBearingTool::WebSearch,
            Some(kind) if kind.starts_with("code_execution_") => FeeBearingTool::CodeExecution,
            Some(_) => FeeBearingTool::Unrecognised,
        };
        return Err(TemplateError::FeeBearingTool(fee));
    }
    Ok(())
}

pub(crate) fn request_encoding(request: &HttpFetchRequest) -> Result<Option<&str>, TemplateError> {
    let mut values = request
        .headers
        .iter()
        .filter(|(name, _)| name == "content-encoding")
        .map(|(_, value)| value.as_str());
    let first = values.next();
    if values.next().is_some() {
        return Err(TemplateError::Malformed);
    }
    Ok(first)
}
