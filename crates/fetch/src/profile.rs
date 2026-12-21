//! Profiles: the seller's only vendor-aware code. A profile reads the model
//! and output cap from a request and refuses what would cost the owner more
//! than tokens, reads usage, terminals and errors from the response, or
//! bounds a model listing request. Each is a versioned name in signed terms.
use crate::dialect::Dialect;
use crate::resource::{
    FeeBearingTool, Fixed, HeaderRule, HeaderValues, InvalidResource, Operation, TemplateError,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

/// The Messages API version a generation or listing profile pins.
pub const ANTHROPIC_VERSION: &str = "2023-06-01";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Profile {
    OpenaiChatV1 { max_output_tokens: u64 },
    OpenaiResponsesV1 { max_output_tokens: u64 },
    AnthropicMessagesV1 { max_output_tokens: u64 },
    OpenaiModelsListV1,
    AnthropicModelsListV1,
}

impl Profile {
    /// The wire format a generation profile reads usage from.
    pub const fn dialect(&self) -> Option<Dialect> {
        match self {
            Self::OpenaiChatV1 { .. } => Some(Dialect::OpenaiChat),
            Self::OpenaiResponsesV1 { .. } => Some(Dialect::OpenaiResponses),
            Self::AnthropicMessagesV1 { .. } => Some(Dialect::AnthropicMessages),
            Self::OpenaiModelsListV1 | Self::AnthropicModelsListV1 => None,
        }
    }

    pub const fn max_output_tokens(&self) -> Option<u64> {
        match self {
            Self::OpenaiChatV1 { max_output_tokens }
            | Self::OpenaiResponsesV1 { max_output_tokens }
            | Self::AnthropicMessagesV1 { max_output_tokens } => Some(*max_output_tokens),
            Self::OpenaiModelsListV1 | Self::AnthropicModelsListV1 => None,
        }
    }

    /// The dialect whose error shapes a response under this profile uses:
    /// a listing's is its vendor's.
    pub const fn error_dialect(&self) -> Dialect {
        match self.dialect() {
            Some(dialect) => dialect,
            None if self.anthropic() => Dialect::AnthropicMessages,
            None => Dialect::OpenaiChat,
        }
    }

    pub const fn listing(&self) -> bool {
        self.dialect().is_none()
    }

    pub(crate) const fn anthropic(&self) -> bool {
        matches!(
            self,
            Self::AnthropicMessagesV1 { .. } | Self::AnthropicModelsListV1
        )
    }

    /// The header rules an operation with this profile starts from: one JSON
    /// content type, an optional JSON or SSE accept, identity response
    /// encoding, and the pinned Messages version. Beta features stay absent
    /// unless the operator lists them.
    pub fn default_headers(&self) -> Vec<HeaderRule> {
        let one = |name: &str, values: &[&str], required| HeaderRule {
            name: name.into(),
            values: HeaderValues::OneOf(values.iter().map(|v| (*v).into()).collect()),
            required,
        };
        let mut rules = vec![];
        if !self.listing() {
            rules.push(one("content-type", &["application/json"], true));
            rules.push(one(
                "accept",
                &["application/json", "text/event-stream"],
                false,
            ));
        } else {
            rules.push(one("accept", &["application/json"], false));
        }
        rules.push(one("accept-encoding", &["identity"], true));
        if self.anthropic() {
            rules.push(one("anthropic-version", &[ANTHROPIC_VERSION], true));
        }
        rules
    }

    /// Reads one signed listing page. Pagination and catalogue ownership stay with the caller.
    pub fn listed_models(&self, body: &[u8]) -> Result<Vec<String>, TemplateError> {
        if !self.listing() || body.len() > crate::http::MAX_HTTP_RESPONSE_BYTES as usize {
            return Err(TemplateError::Profile);
        }
        let page = crate::json::unique_json(body).map_err(|_| TemplateError::Malformed)?;
        let entries = page
            .get("data")
            .and_then(Value::as_array)
            .ok_or(TemplateError::Malformed)?;
        if entries.len() > crate::resource::MAX_MODELS {
            return Err(TemplateError::Model);
        }
        let mut models = Vec::with_capacity(entries.len());
        for entry in entries {
            let model = entry
                .get("id")
                .and_then(Value::as_str)
                .ok_or(TemplateError::Model)?;
            if model.is_empty() || model.len() > 256 || models.iter().any(|id| id == model) {
                return Err(TemplateError::Model);
            }
            models.push(model.to_owned());
        }
        Ok(models)
    }

    /// A header that changes what the vendor does. A gateway refuses one the
    /// operation does not list rather than dropping it.
    pub fn semantic_header(&self, name: &str) -> bool {
        if self.anthropic() {
            matches!(name, "anthropic-beta" | "anthropic-version")
        } else {
            name == "openai-beta"
        }
    }

    pub(crate) fn validate(&self, operation: &Operation) -> Result<(), InvalidResource> {
        let rule = |name: &str| operation.headers.iter().find(|r| r.name == name);
        if self.anthropic() && !rule("anthropic-version").is_some_and(|r| r.required &&
            matches!(&r.values, HeaderValues::OneOf(v) if v.as_slice() == [ANTHROPIC_VERSION])) {
            return Err(TemplateError::Headers.detail(format!(
                "profile requires anthropic-version: {ANTHROPIC_VERSION}"
            )));
        }
        // The classifier reads only an identity body.
        if !rule("accept-encoding").is_some_and(|r| {
            r.required
                && matches!(&r.values, HeaderValues::OneOf(v) if v.as_slice() == ["identity"])
        }) {
            return Err(TemplateError::Headers.detail("profile requires accept-encoding: identity"));
        }
        match self.dialect() {
            Some(dialect) => {
                if rule("accept").is_some_and(|r| !matches!(&r.values, HeaderValues::OneOf(v)
                        if v.iter().all(|v| matches!(v.as_str(), "application/json" | "text/event-stream"))))
                {
                    return Err(TemplateError::Headers.detail(
                        "profile only allows application/json or text/event-stream in accept",
                    ));
                }
                if self.max_output_tokens() == Some(0) {
                    return Err(
                        TemplateError::GenerationCap.detail("max_output_tokens must be positive")
                    );
                }
                if operation.method != "POST"
                    || operation.max_request_body_bytes == 0
                    || !operation.formats.contains(&dialect)
                {
                    return Err(TemplateError::Profile.detail(
                        "generation requires POST, a positive max_request_body_bytes \
                         and the profile dialect in formats",
                    ));
                }
            }
            None => {
                if operation.method != "GET"
                    || operation.max_request_body_bytes != 0
                    || operation.models.is_some()
                {
                    return Err(TemplateError::Profile.detail(
                        "model listing requires GET, max_request_body_bytes = 0 and no models",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Checks a generation request's signed body and returns its output cap.
    /// `betas` are the features its `anthropic-beta` header names.
    pub(crate) fn check(
        &self,
        request: &Map<String, Value>,
        betas: &BTreeSet<&str>,
    ) -> Result<u64, TemplateError> {
        let (Some(dialect), Some(max)) = (self.dialect(), self.max_output_tokens()) else {
            return Ok(0);
        };
        match dialect {
            // A Responses body goes to the vendor as signed, so its fixed
            // fields must already be neutral.
            Dialect::OpenaiResponses => {
                check_fixed(request, true).map_err(TemplateError::Fixed)?;
                check_responses_tools(request)?;
            }
            Dialect::AnthropicMessages => {
                check_messages_state(request, betas).map_err(TemplateError::Fixed)?;
                check_messages_tools(request)?;
            }
            Dialect::OpenaiChat => {
                check_fixed(request, false).map_err(TemplateError::Fixed)?;
                if request.contains_key("audio")
                    || request.get("modalities").is_some_and(|v| {
                        !v.as_array()
                            .is_some_and(|a| a.len() == 1 && a[0].as_str() == Some("text"))
                    })
                {
                    return Err(TemplateError::AudioOutput);
                }
                if request
                    .get("web_search_options")
                    .is_some_and(|v| !v.is_null())
                {
                    return Err(TemplateError::FeeBearingTool(FeeBearingTool::WebSearch));
                }
                if let Some(tools) = request.get("tools") {
                    for tool in tools.as_array().ok_or(TemplateError::Malformed)? {
                        if !matches!(
                            tool.get("type").and_then(Value::as_str),
                            Some("function" | "custom")
                        ) {
                            return Err(TemplateError::FeeBearingTool(
                                FeeBearingTool::Unrecognised,
                            ));
                        }
                    }
                }
            }
        }
        if request.get("n").is_some_and(|n| n.as_u64() != Some(1)) {
            return Err(TemplateError::GenerationCap);
        }
        let field = dialect.cap_field();
        let cap = if dialect == Dialect::OpenaiChat && request.contains_key("max_completion_tokens")
        {
            let cap = request["max_completion_tokens"]
                .as_u64()
                .ok_or(TemplateError::GenerationCap)?;
            if request.get(field).is_some_and(|v| v.as_u64() != Some(cap)) {
                return Err(TemplateError::GenerationCap);
            }
            cap
        } else {
            request
                .get(field)
                .and_then(Value::as_u64)
                .ok_or(TemplateError::GenerationCap)?
        };
        if cap == 0 || cap > max {
            return Err(TemplateError::GenerationOutOfBounds {
                requested: cap,
                allowed: max,
            });
        }
        if let Some(stream) = request.get("stream") {
            let stream = stream.as_bool().ok_or(TemplateError::StreamUsage)?;
            if stream
                && dialect == Dialect::OpenaiChat
                && request
                    .get("stream_options")
                    .and_then(|options| options.get("include_usage"))
                    .and_then(Value::as_bool)
                    != Some(true)
            {
                return Err(TemplateError::StreamUsage);
            }
        }
        Ok(cap)
    }

    /// The buyer's completion of a generation body: the operation's cap when
    /// the request names none, an unstored Responses request, and usage on a
    /// streamed Chat request.
    #[cfg(feature = "compression")]
    pub(crate) fn prepare(
        &self,
        body: &[u8],
        betas: &BTreeSet<&str>,
    ) -> Result<Vec<u8>, TemplateError> {
        let (Some(dialect), Some(max)) = (self.dialect(), self.max_output_tokens()) else {
            return Ok(body.to_vec());
        };
        let mut value = crate::json::unique_json(body).map_err(|_| TemplateError::Malformed)?;
        let object = value.as_object_mut().ok_or(TemplateError::Malformed)?;
        // Preserve the signed representation when preparation changes no fields.
        if self.check(object, betas).is_ok() {
            return Ok(body.to_vec());
        }
        let field = dialect.cap_field();
        if !(object.contains_key(field)
            || dialect == Dialect::OpenaiChat && object.contains_key("max_completion_tokens"))
        {
            object.insert(field.into(), max.into());
        }
        if dialect == Dialect::OpenaiResponses {
            object.entry("store").or_insert(Value::Bool(false));
        }
        if dialect == Dialect::OpenaiChat
            && object.get("stream").and_then(Value::as_bool) == Some(true)
        {
            object
                .entry("stream_options")
                .or_insert_with(|| serde_json::json!({}))
                .as_object_mut()
                .ok_or(TemplateError::StreamUsage)?
                .insert("include_usage".into(), true.into());
        }
        serde_json::to_vec(&value).map_err(|_| TemplateError::Malformed)
    }
}

/// The request's one `content-encoding`, if it has one.
#[cfg(feature = "compression")]
pub(crate) fn request_encoding(
    request: &crate::http::HttpFetchRequest,
) -> Result<Option<&str>, TemplateError> {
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

/// Keys that name state held by the owner's vendor account, refused wherever
/// they occur in a request: files, vector stores, containers and connectors.
/// A string `container` names an existing container; an `item_reference`
/// names a stored item.
const ACCOUNT_REFERENCE_KEYS: &[&str] = &[
    "file_id",
    "file_ids",
    "vector_store_ids",
    "container_id",
    "connector_id",
];

/// Walks the whole request, except the caller's own JSON Schemas (a function
/// tool's `parameters`, a format's `schema`), whose property names are not
/// vendor fields.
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

/// Refuses the fields every Responses request has fixed (see [`Fixed`]).
fn check_fixed(request: &Map<String, Value>, require_store: bool) -> Result<(), Fixed> {
    let set = |value: Option<&Value>| {
        value.is_some_and(|v| !matches!(v, Value::Null | Value::Bool(false)))
    };
    if (require_store || request.contains_key("store"))
        && request.get("store") != Some(&Value::Bool(false))
    {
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
    if request
        .get("service_tier")
        .is_some_and(|tier| !tier.is_null() && !matches!(tier.as_str(), Some("auto" | "default")))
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

/// The top-level Messages fields a request may set: each is priced in tokens
/// and names nothing the owner's workspace holds. From
/// `anthropic/types/message_create_params.py`: `model`, `messages`,
/// `max_tokens`, `system`, `stop_sequences`, `stream`, `tools`,
/// `tool_choice`, `metadata` (a tag, which Claude Code sends), `thinking`,
/// `cache_control` (cache writes are metered) and `output_config` (effort and
/// output format). `temperature`, `top_p` and `top_k` are sampling settings
/// the pinned version accepts. Everything else is refused, notably
/// `container`, `diagnostics`, `inference_geo`, `service_tier`, `speed`,
/// `user_profile_id`, `workspace_id` and beta fields such as `mcp_servers`.
const MESSAGES_FIELDS: &[&str] = &[
    "model",
    "messages",
    "max_tokens",
    "system",
    "stop_sequences",
    "stream",
    "temperature",
    "top_p",
    "top_k",
    "tools",
    "tool_choice",
    "metadata",
    "thinking",
    "cache_control",
    "output_config",
];

/// Each beta a Messages request may name, with the top-level fields it
/// unlocks. From `anthropic/types/beta/message_create_params.py`
/// (`context_management`) and `anthropic/types/anthropic_beta_param.py`
/// (`context-management-2025-06-27`).
const BETA_FIELDS: &[(&str, &[&str])] =
    &[("context-management-2025-06-27", &["context_management"])];

/// Refuses a Messages field outside [`MESSAGES_FIELDS`] and the fields of
/// the betas the request names, a cache lifetime other than the default, and
/// a content block that names a file held by the owner's workspace. Only
/// content blocks and tool definitions are read, so a caller's tool schemas
/// and tool inputs pass whatever their property names.
fn check_messages_state(request: &Map<String, Value>, betas: &BTreeSet<&str>) -> Result<(), Fixed> {
    let unlocked = |key: &str| {
        BETA_FIELDS
            .iter()
            .any(|(beta, fields)| betas.contains(beta) && fields.contains(&key))
    };
    if request
        .keys()
        .any(|key| !MESSAGES_FIELDS.contains(&key.as_str()) && !unlocked(key))
    {
        return Err(Fixed::Field);
    }
    cache_ttl(request.get("cache_control"))?;
    for tool in request
        .get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        cache_ttl(tool.get("cache_control"))?;
    }
    let messages = request.get("messages").and_then(Value::as_array);
    for content in messages
        .into_iter()
        .flatten()
        .filter_map(|message| message.get("content"))
        .chain(request.get("system"))
    {
        check_content(content)?;
    }
    Ok(())
}

/// Admits only the default 5-minute cache lifetime.
// PR3: rate 1-hour cache writes separately, then admit "1h".
fn cache_ttl(control: Option<&Value>) -> Result<(), Fixed> {
    match control.and_then(|c| c.get("ttl")) {
        None => Ok(()),
        Some(ttl) if ttl.as_str() == Some("5m") => Ok(()),
        Some(_) => Err(Fixed::CacheTtl),
    }
}

/// Content is a string, one block or a list of blocks. A block nests more
/// in its `content` (tool and server tool results, a content document) and
/// its `source`. Any `file` source or `file_id` names a workspace file: an
/// image or document source, a container upload or a code execution output.
fn check_content(content: &Value) -> Result<(), Fixed> {
    let block = match content {
        Value::Array(blocks) => return blocks.iter().try_for_each(check_content),
        Value::Object(block) => block,
        _ => return Ok(()),
    };
    cache_ttl(block.get("cache_control"))?;
    let source = block
        .get("source")
        .and_then(|s| s.get("type"))
        .and_then(Value::as_str);
    if source == Some("file") || block.contains_key("file_id") {
        return Err(Fixed::AccountState);
    }
    ["content", "source"]
        .into_iter()
        .filter_map(|key| block.get(key))
        .try_for_each(check_content)
}

/// Tool types that are token-priced regardless of their settings. The shell
/// tool is checked separately because its environment determines whether it
/// runs locally or uses a hosted container.
const TOKEN_PRICED_TOOLS: &[&str] = &[
    "function",
    "custom",
    "local_shell",
    "apply_patch",
    "computer_use_preview",
    "mcp",
];

/// Refuses a fee-bearing built-in tool wherever a Responses request declares
/// tools: its `tools`, and the `tools` of an `additional_tools` input item.
fn check_responses_tools(request: &Map<String, Value>) -> Result<(), TemplateError> {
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

/// A `namespace` groups tools under a name and bills nothing itself; the
/// tools inside it are checked like any others.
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

/// The Anthropic-defined tools that run on the caller's side, by exact
/// versioned type, from `anthropic/types/tool_union_param.py`. `wait_20261101`
/// is one: "The API does not wait ... answer the `wait` call with a
/// `tool_result` of its own" (`wait_tool_20261101_param.py`).
/// `browser_toolset_20260801` is not documented as running on either side,
/// so it is refused.
const CLIENT_TOOLS: &[&str] = &[
    "bash_20250124",
    "text_editor_20250124",
    "text_editor_20250429",
    "text_editor_20250728",
    "memory_20250818",
    "computer_toolset_20260801",
    "wait_20261101",
];

/// Admits only client tools: the caller's own (no type, or `custom`) and
/// [`CLIENT_TOOLS`]. Every server tool runs in the owner's account and is
/// refused.
fn check_messages_tools(request: &Map<String, Value>) -> Result<(), TemplateError> {
    for tool in request
        .get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let fee = match tool.get("type").and_then(Value::as_str) {
            None | Some("custom") => continue,
            Some(kind) if CLIENT_TOOLS.contains(&kind) => continue,
            Some(kind) if kind.starts_with("web_search_") => FeeBearingTool::WebSearch,
            Some(kind) if kind.starts_with("code_execution_") => FeeBearingTool::CodeExecution,
            Some(kind)
                if kind.starts_with("web_fetch_") || kind.starts_with("tool_search_tool_") =>
            {
                FeeBearingTool::ServerTool
            }
            Some(_) => FeeBearingTool::Unrecognised,
        };
        return Err(TemplateError::FeeBearingTool(fee));
    }
    Ok(())
}

/// What a vendor's error body says about the seller's account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VendorError {
    AccountModel,
    Credential,
    /// The account's quota or credit is used up.
    Quota,
}

/// Reads a JSON error body under a generation profile. Only codes these
/// vendors document count; anything else leaves the status to decide.
#[cfg(test)]
fn vendor_error(dialect: Dialect, status: u16, body: &[u8]) -> Option<VendorError> {
    let value = crate::json::unique_json(body).ok()?;
    error_code(dialect, status, value.get("error")?)
}

/// Anthropic `error.type` values that report on the seller's account.
#[cfg(any(feature = "usage", test))]
pub(crate) const ANTHROPIC_ERRORS: &[(&str, VendorError)] = &[
    ("authentication_error", VendorError::Credential),
    ("billing_error", VendorError::Quota),
    ("overloaded_error", VendorError::AccountModel),
    ("rate_limit_error", VendorError::AccountModel),
    ("api_error", VendorError::AccountModel),
];

/// The one 400 `invalid_request_error` message that reports exhausted credit.
#[cfg(any(feature = "usage", test))]
pub(crate) const ANTHROPIC_CREDIT_REFUSAL: &str = "Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits.";

/// OpenAI `error.code` values that report on the seller's account. An
/// `error.type` of `insufficient_quota` also counts, before the code.
#[cfg(any(feature = "usage", test))]
pub(crate) const OPENAI_ERRORS: &[(&str, VendorError)] = &[
    ("insufficient_quota", VendorError::Quota),
    ("rate_limit_exceeded", VendorError::AccountModel),
    ("server_error", VendorError::AccountModel),
    ("model_not_found", VendorError::AccountModel),
    ("invalid_api_key", VendorError::Credential),
    ("account_deactivated", VendorError::Credential),
];

#[cfg(any(feature = "usage", test))]
pub(crate) fn error_code(dialect: Dialect, status: u16, error: &Value) -> Option<VendorError> {
    let text = |key: &str| error.get(key).and_then(Value::as_str).unwrap_or_default();
    let find = |table: &[(&str, VendorError)], code: &str| {
        table.iter().find(|(c, _)| *c == code).map(|(_, e)| *e)
    };
    match dialect {
        Dialect::AnthropicMessages => match text("type") {
            "invalid_request_error"
                if status == 400 && text("message") == ANTHROPIC_CREDIT_REFUSAL =>
            {
                Some(VendorError::Quota)
            }
            kind => find(ANTHROPIC_ERRORS, kind),
        },
        Dialect::OpenaiChat | Dialect::OpenaiResponses => {
            if text("type") == "insufficient_quota" {
                return Some(VendorError::Quota);
            }
            find(OPENAI_ERRORS, text("code"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn check(profile: &Profile, body: &Value) -> Result<u64, TemplateError> {
        profile.check(body.as_object().unwrap(), &BTreeSet::new())
    }

    #[test]
    fn listing_pages_are_bounded_and_have_unique_model_ids() {
        for profile in [Profile::OpenaiModelsListV1, Profile::AnthropicModelsListV1] {
            assert_eq!(
                profile
                    .listed_models(br#"{"data":[{"id":"a"},{"id":"b"}]}"#)
                    .unwrap(),
                ["a", "b"]
            );
            for bad in [
                r#"{"data":[{"id":"a"},{"id":"a"}]}"#,
                r#"{"data":[{"id":"a","id":"b"}]}"#,
                r#"{"data":[{"id":""}]}"#,
                r#"{"data":{}}"#,
            ] {
                assert!(profile.listed_models(bad.as_bytes()).is_err());
            }
            let entries: Vec<_> = (0..=crate::resource::MAX_MODELS)
                .map(|n| json!({"id":n.to_string()}))
                .collect();
            assert!(
                profile
                    .listed_models(&serde_json::to_vec(&json!({"data":entries})).unwrap())
                    .is_err()
            );
        }
    }

    const RESPONSES: Profile = Profile::OpenaiResponsesV1 {
        max_output_tokens: 8,
    };

    /// A Codex CLI turn (the structure of a captured request, text
    /// shortened) is admitted once its gateway adds the output cap; a
    /// fee-bearing tool declared inside an `additional_tools` input item or a
    /// namespace is refused like one in `tools`.
    #[test]
    fn a_codex_cli_turn_is_admitted_and_the_tools_it_declares_are_checked() {
        let mut turn: Value = serde_json::from_str(include_str!(
            "../../adaptors/tests/fixtures/agents/codex-cli-responses.json"
        ))
        .unwrap();
        assert_eq!(check(&RESPONSES, &turn), Err(TemplateError::GenerationCap));
        turn["max_output_tokens"] = 8.into();
        assert_eq!(check(&RESPONSES, &turn), Ok(8));
        let smuggled: [(fn(&mut Value), _); 5] = [
            (
                |turn| {
                    turn["input"][0]["tools"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"type":"code_interpreter","container":{"type":"auto"}}))
                },
                FeeBearingTool::CodeInterpreter,
            ),
            (
                |turn| {
                    turn["input"][0]["tools"][0]["tools"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"type":"image_generation"}))
                },
                FeeBearingTool::ImageGeneration,
            ),
            (
                |turn| {
                    turn["tools"] =
                        json!([{"type":"namespace","name":"n","tools":[{"type":"a_future_tool"}]}])
                },
                FeeBearingTool::Unrecognised,
            ),
            (
                |turn| {
                    turn["input"][0]["tools"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"type":"web_search_preview"}))
                },
                FeeBearingTool::WebSearch,
            ),
            (
                |turn| {
                    turn["input"][0]["tools"][0]["tools"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"type":"shell","environment":{"type":"container_auto"}}))
                },
                FeeBearingTool::HostedShell,
            ),
        ];
        for (smuggle, tool) in smuggled {
            let mut request = turn.clone();
            smuggle(&mut request);
            assert_eq!(
                check(&RESPONSES, &request),
                Err(TemplateError::FeeBearingTool(tool))
            );
        }
    }

    /// A Responses body goes to the vendor as signed: it cannot store,
    /// continue or reach state held in the seller's account.
    #[test]
    fn a_responses_body_cannot_reach_account_state() {
        let body = json!({"model":"m","input":"hi","max_output_tokens":8,"store":false});
        assert_eq!(check(&RESPONSES, &body), Ok(8));
        let mut stored = body.clone();
        stored["store"] = true.into();
        assert!(matches!(
            check(&RESPONSES, &stored),
            Err(TemplateError::Fixed(_))
        ));
        let mut continued = body.clone();
        continued["previous_response_id"] = "resp_1".into();
        assert!(matches!(
            check(&RESPONSES, &continued),
            Err(TemplateError::Fixed(_))
        ));
        let mut shell = body;
        shell["tools"] = json!([{
            "type": "shell",
            "environment": {"type":"container_reference","container_id":"cntr_fixture"}
        }]);
        assert_eq!(
            check(&RESPONSES, &shell),
            Err(TemplateError::Fixed(Fixed::AccountState))
        );
    }

    #[test]
    fn vendor_errors_name_quota_and_credentials() {
        let anthropic = |kind: &str, message: &str| {
            json!({"type":"error","error":{"type":kind,"message":message}}).to_string()
        };
        assert_eq!(
            vendor_error(
                Dialect::AnthropicMessages,
                400,
                anthropic("authentication_error", "invalid x-api-key").as_bytes()
            ),
            Some(VendorError::Credential)
        );
        let openai = |code: &str| json!({"error":{"code":code,"message":""}}).to_string();
        assert_eq!(
            vendor_error(
                Dialect::OpenaiChat,
                400,
                openai("insufficient_quota").as_bytes()
            ),
            Some(VendorError::Quota)
        );
        assert_eq!(
            vendor_error(
                Dialect::OpenaiChat,
                400,
                openai("rate_limit_exceeded").as_bytes()
            ),
            Some(VendorError::AccountModel)
        );
    }
}
