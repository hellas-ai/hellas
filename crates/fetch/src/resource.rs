//! A seller's signed HTTP resource: one destination and its ordered
//! operations. A grant and a paid offer sign the same terms, so a buyer is
//! held to the same origin, TLS, paths, headers, caps and profile as a friend.
//! Repair belongs to the signing buyer; a seller only compares the signed
//! request with these terms.
use crate::dialect::{Dialect, Quirk};
use crate::http::{
    HttpFetchRequest, MAX_HTTP_HEADERS, MAX_HTTP_REQUEST_BODY_BYTES, MAX_HTTP_RESPONSE_BYTES,
    MAX_HTTP_RESPONSE_HEADERS, check_headers, credential_header, path,
};
use crate::profile::Profile;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_OPERATIONS: usize = 32;
pub(crate) const MAX_MODELS: usize = 128;
const MAX_REPLACED: usize = 8;
const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpTls {
    pub roots: HttpTrustRoots,
    /// Additional SHA-256 pins over the leaf certificate's DER SPKI.
    #[serde(default)]
    pub spki_sha256: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum HttpTrustRoots {
    WebPki,
    /// Exact base64 DER trust anchors, without implicit system roots.
    Certificates {
        der_base64: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpResource {
    /// Scheme, host and port.
    pub origin: String,
    /// Present exactly when the origin is HTTPS. A plain HTTP origin must be
    /// one of its provider's `plain_http_hosts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<HttpTls>,
    /// No two operations admit the same request.
    pub operations: Vec<Operation>,
}

/// One kind of request: its route, caps, headers, the seller's credential
/// headers, the wire formats a buyer may encode it in, and its profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub method: String,
    /// An exact path with at most one `{segment}` standing for one canonical
    /// path segment.
    pub path: String,
    /// Exact serialized queries; without any the request has no query.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub queries: Vec<String>,
    pub max_request_body_bytes: u32,
    pub max_response_bytes: u32,
    /// The only headers a request may carry, each at most once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HeaderRule>,
    /// Response fields the seller may sign for this operation.
    pub response_headers: Vec<String>,
    /// Headers the seller sets from its own credentials. Their values are
    /// private; a request may not carry them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replace: Vec<String>,
    /// Wire formats a buyer may encode the body in.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub formats: BTreeSet<Dialect>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub quirks: BTreeSet<Quirk>,
    /// Exact model identifiers the JSON body's `model` may name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<ModelPolicy>,
    /// The seller's only vendor-aware reader of the exchange. Without one the
    /// operation is priced per request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
}

/// A model field with an open catalogue or a signed list of names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelPolicy {
    Any,
    #[serde(untagged)]
    Only(Vec<String>),
}
impl From<Vec<String>> for ModelPolicy {
    fn from(names: Vec<String>) -> Self {
        Self::Only(names)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderRule {
    pub name: String,
    pub values: HeaderValues,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderValues {
    Any,
    OneOf(Vec<String>),
    /// A token set: a comma-separated list, each item one of these and named
    /// once, in any order. The signed request carries the set normalised.
    ListOf(Vec<String>),
}

/// Headers whose value is always a token set ([`HeaderValues::ListOf`]):
/// `anthropic-beta` names beta features, each a token the profile can read
/// (its fields are in the profile's beta table).
pub const TOKEN_SET_HEADERS: &[&str] = &["anthropic-beta"];

/// The operation a request matched and the output tokens it may generate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selected {
    pub model: Option<String>,
    pub request_bytes: u64,
    pub operation: usize,
    pub output_cap: u64,
}

/// Why a signed request or a resource falls outside its terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum TemplateError {
    #[error("request model is outside the resource policy")]
    Model,
    #[error(transparent)]
    Fixed(Fixed),
    #[error(
        "request uses {0}, whose cost to the owner is not only tokens; this resource does not allow fee-bearing tools"
    )]
    FeeBearingTool(FeeBearingTool),
    #[error("request origin (scheme, host and port) differs from the resource's")]
    Origin,
    #[error("request path, query or method is outside the resource")]
    PathMethod,
    #[error("two operations of the resource admit the same request")]
    Overlap,
    #[error(
        "request TLS terms differ from the resource's: HTTPS needs its exact trust roots and pins, plain HTTP has none"
    )]
    Tls,
    #[error("request headers are outside the operation's header policy")]
    Headers,
    #[error("generation only admits text output")]
    AudioOutput,
    #[error("invalid generation bound")]
    GenerationCap,
    #[error(
        "invalid generation bound: the request asks for {requested} output tokens; \
         the operation allows 1 to {allowed}"
    )]
    GenerationOutOfBounds { requested: u64, allowed: u64 },
    #[error("invalid streaming usage request")]
    StreamUsage,
    #[error("request body exceeds the operation's byte limit")]
    BodyCap,
    #[error("response byte limit differs from what the operation allows")]
    ResponseCap,
    #[error("the operation's profile does not fit its method, body or formats")]
    Profile,
    #[error("malformed resource request")]
    Malformed,
}
impl From<crate::http::HttpRequestError> for TemplateError {
    fn from(_: crate::http::HttpRequestError) -> Self {
        Self::Malformed
    }
}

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
    /// A vendor tool that runs in the owner's account, such as web fetch.
    ServerTool,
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
            Self::ServerTool => "a server tool that runs in the owner's vendor account",
            Self::Unrecognised => "an unrecognised built-in tool",
        })
    }
}

/// A fixed generation request field. The result depends only on the
/// signed request, and a recipient spends tokens from the owner's vendor
/// account and nothing else: it cannot reach state the account holds, raise
/// the price per token, or tag the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum Fixed {
    #[error("request must not let the vendor store the response")]
    Stored,
    #[error(
        "request uses a stored response, message, conversation, prompt, item or background run of the owner's vendor account"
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
    #[error("request sets a field its profile does not admit")]
    Field,
    #[error("request asks for a cache lifetime other than the default 5 minutes")]
    CacheTtl,
}

impl HttpTls {
    pub fn validate(&self) -> Result<(), crate::http::HttpRequestError> {
        use crate::http::{HttpRequestError, decode_base64, decode_pin};
        if let HttpTrustRoots::Certificates { der_base64 } = &self.roots {
            if der_base64.is_empty() || der_base64.len() > 16 {
                return Err(HttpRequestError("trust anchor count"));
            }
            for der in der_base64 {
                if der.is_empty() || der.len() > 32768 {
                    return Err(HttpRequestError("trust anchor size"));
                }
                decode_base64(der)?;
            }
        }
        if self.spki_sha256.len() > 16 {
            return Err(HttpRequestError("SPKI pin count"));
        }
        for pin in &self.spki_sha256 {
            decode_pin(pin)?;
        }
        Ok(())
    }
}

/// A resource definition error, before any request is made.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct InvalidResource {
    #[source]
    pub reason: TemplateError,
    message: String,
}

impl TemplateError {
    pub(crate) fn detail(self, message: impl Into<String>) -> InvalidResource {
        InvalidResource {
            reason: self,
            message: message.into(),
        }
    }
}

impl HttpResource {
    pub fn validate(&self) -> Result<(), InvalidResource> {
        let origin = || {
            TemplateError::Origin
                .detail("origin must be a canonical HTTP or HTTPS origin (scheme, host and port)")
        };
        let url = url::Url::parse(&self.origin).map_err(|_| origin())?;
        if !matches!(url.scheme(), "https" | "http")
            || url.origin().ascii_serialization() != self.origin
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(origin());
        }
        if (url.scheme() == "https") != self.tls.is_some() {
            return Err(TemplateError::Tls
                .detail("tls must be present for HTTPS and absent for plain HTTP"));
        }
        if let Some(tls) = &self.tls {
            tls.validate()
                .map_err(|error| TemplateError::Tls.detail(format!("invalid tls: {}", error.0)))?;
        }
        if self.operations.is_empty() || self.operations.len() > MAX_OPERATIONS {
            return Err(TemplateError::PathMethod
                .detail(format!("expected 1 to {MAX_OPERATIONS} operations")));
        }
        let private = self.private_headers();
        for (index, operation) in self.operations.iter().enumerate() {
            operation.validate(self, &private).map_err(|error| {
                error.reason.detail(format!(
                    "operations[{index}] ({} {}): {error}",
                    operation.method, operation.path
                ))
            })?;
            if let Some(other) = self.operations[..index]
                .iter()
                .position(|other| other.overlaps(operation))
            {
                return Err(TemplateError::Overlap.detail(format!(
                    "operations[{index}] ({} {}) overlaps operations[{other}]",
                    operation.method, operation.path
                )));
            }
        }
        Ok(())
    }

    /// Account headers shared by all operations at the resource origin.
    pub fn private_headers(&self) -> Vec<String> {
        self.operations
            .iter()
            .flat_map(|op| op.replace.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// At least one operation sets a seller credential header.
    pub fn account_backed(&self) -> bool {
        self.operations.iter().any(|op| !op.replace.is_empty())
    }

    /// At least one operation reads usage from the vendor's bytes.
    pub fn metered(&self) -> bool {
        self.operations.iter().any(Operation::metered)
    }

    /// The one operation the signed request matches, after every check its
    /// terms make on the exact signed bytes.
    pub fn select(&self, request: &HttpFetchRequest) -> Result<Selected, TemplateError> {
        let (operation, terms) = self.route(request)?;
        let body = request.body()?;
        let (output_cap, model) = terms.check(request, &body)?;
        Ok(Selected {
            operation,
            output_cap,
            model,
            request_bytes: body.len() as u64,
        })
    }

    /// Locate the operation by its signed destination, method and path before buyer preparation.
    pub fn route(&self, request: &HttpFetchRequest) -> Result<(usize, &Operation), TemplateError> {
        request.validate()?;
        let url = request.parsed_url()?;
        if url.origin().ascii_serialization() != self.origin {
            return Err(TemplateError::Origin);
        }
        if request.tls != self.tls {
            return Err(TemplateError::Tls);
        }
        self.operations
            .iter()
            .enumerate()
            .find(|(_, op)| {
                op.method == request.method
                    && path::matches(&op.path, url.path())
                    && match url.query() {
                        None => op.queries.is_empty(),
                        Some(query) => op.queries.iter().any(|allowed| allowed == query),
                    }
            })
            .ok_or(TemplateError::PathMethod)
    }

    /// Completes a request under its operation before signing: a missing
    /// output cap is the operation's, a required header with one allowed
    /// value is set, a body in an encoding the operation does not sign is
    /// decoded, and a profile's fixed fields are written. An explicit
    /// excessive cap is refused, never reduced.
    #[cfg(feature = "compression")]
    pub fn prepare(&self, request: &mut HttpFetchRequest) -> Result<Selected, TemplateError> {
        let (_, operation) = self.route(request)?;
        let mut candidate = request.clone();
        for rule in &operation.headers {
            if let (true, HeaderValues::OneOf(values)) = (rule.required, &rule.values)
                && let [value] = values.as_slice()
                && !candidate.headers.iter().any(|(name, _)| *name == rule.name)
            {
                candidate.headers.push((rule.name.clone(), value.clone()));
            }
            if let HeaderValues::ListOf(_) = rule.values {
                for (_, value) in candidate
                    .headers
                    .iter_mut()
                    .filter(|(name, _)| *name == rule.name)
                {
                    *value = normalised_set(value);
                }
            }
        }
        use base64::Engine as _;
        // An operation that does not sign a request encoding signs the
        // decoded body, so the seller reads and the vendor gets plain bytes.
        if !operation
            .headers
            .iter()
            .any(|rule| rule.name == "content-encoding")
            && let Some(encoding) = crate::profile::request_encoding(&candidate)?
        {
            let decoded = crate::usage::decode_request_body(Some(encoding), &candidate.body()?)
                .map_err(|_| TemplateError::Malformed)?
                .into_owned();
            candidate
                .headers
                .retain(|(name, _)| name != "content-encoding");
            candidate.body_base64 = base64::engine::general_purpose::STANDARD.encode(decoded);
        }
        if let Some(profile) = &operation.profile
            && profile.dialect().is_some()
        {
            let body = profile.prepare(&candidate.body()?, &betas(&candidate))?;
            candidate.body_base64 = base64::engine::general_purpose::STANDARD.encode(body);
        }
        let selected = self.select(&candidate)?;
        *request = candidate;
        Ok(selected)
    }
}

impl Operation {
    /// An operation under `profile`, with its default headers and, for a
    /// generation, its own wire format. A listing has no body.
    pub fn profiled(path: &str, profile: Profile, max_request_body_bytes: u32) -> Self {
        let listing = profile.listing();
        Self {
            method: if listing { "GET" } else { "POST" }.into(),
            path: path.into(),
            queries: vec![],
            max_request_body_bytes: if listing { 0 } else { max_request_body_bytes },
            max_response_bytes: MAX_HTTP_RESPONSE_BYTES,
            headers: profile.default_headers(),
            response_headers: crate::http::PUBLIC_RESPONSE_HEADERS
                .iter()
                .map(|s| (*s).into())
                .collect(),
            replace: vec![],
            formats: profile.dialect().into_iter().collect(),
            quirks: BTreeSet::new(),
            models: None,
            profile: Some(profile),
        }
    }

    /// An unprofiled operation, priced per request, admitting any value of
    /// each named header.
    pub fn plain(method: &str, path: &str, max_request_body_bytes: u32, headers: &[&str]) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
            queries: vec![],
            max_request_body_bytes,
            max_response_bytes: MAX_HTTP_RESPONSE_BYTES,
            headers: headers
                .iter()
                .map(|name| HeaderRule {
                    name: (*name).into(),
                    values: HeaderValues::Any,
                    required: false,
                })
                .collect(),
            response_headers: crate::http::PUBLIC_RESPONSE_HEADERS
                .iter()
                .map(|s| (*s).into())
                .collect(),
            replace: vec![],
            formats: BTreeSet::new(),
            quirks: BTreeSet::new(),
            models: None,
            profile: None,
        }
    }

    pub fn listed_models(&self) -> Option<&[String]> {
        match self.models.as_ref() {
            Some(ModelPolicy::Only(names)) => Some(names),
            _ => None,
        }
    }
    pub fn metered(&self) -> bool {
        self.profile.as_ref().is_some_and(|p| p.dialect().is_some())
    }

    fn validate(&self, resource: &HttpResource, private: &[String]) -> Result<(), InvalidResource> {
        if !METHODS.contains(&self.method.as_str())
            || self.path.starts_with("//")
            || self.path.contains(['?', '#', '\\'])
            || path::validate_scope(&self.path).is_err()
            || self.queries.len() > 32
            || self.queries.iter().map(String::len).sum::<usize>() > 16 * 1024
        {
            return Err(TemplateError::PathMethod.detail("invalid method, path or query"));
        }
        let literal = self.path.replace("{segment}", "segment");
        let mut queries = BTreeSet::new();
        for query in &self.queries {
            let target = format!("{}{literal}?{query}", resource.origin);
            let url = url::Url::parse(&target)
                .map_err(|_| TemplateError::PathMethod.detail("invalid query"))?;
            if query.is_empty()
                || target.len() > 8192
                || !queries.insert(query)
                || url.path() != literal
                || url.query() != Some(query)
                || url.fragment().is_some()
            {
                return Err(TemplateError::PathMethod.detail("invalid or duplicate query"));
            }
        }
        if self.max_request_body_bytes as usize > MAX_HTTP_REQUEST_BODY_BYTES {
            return Err(TemplateError::BodyCap.detail(format!(
                "max_request_body_bytes is {}, maximum is {MAX_HTTP_REQUEST_BODY_BYTES}",
                self.max_request_body_bytes
            )));
        }
        if self.max_response_bytes == 0 || self.max_response_bytes > MAX_HTTP_RESPONSE_BYTES {
            return Err(TemplateError::ResponseCap.detail(format!(
                "max_response_bytes is {}, expected 1 to {MAX_HTTP_RESPONSE_BYTES}",
                self.max_response_bytes
            )));
        }
        if self.response_headers.len() > MAX_HTTP_RESPONSE_HEADERS {
            return Err(TemplateError::Headers.detail(format!(
                "response_headers allows at most {MAX_HTTP_RESPONSE_HEADERS} entries"
            )));
        }
        let mut seen = BTreeSet::new();
        for name in &self.response_headers {
            if !seen.insert(name.as_str())
                || !crate::http::public_header(name, private, &[])
                || check_headers(&[(name.clone(), String::new())], false).is_err()
            {
                return Err(TemplateError::Headers
                    .detail(format!("invalid or duplicate response header {name:?}")));
            }
        }
        let missing: Vec<_> = ["content-type", "content-encoding", "retry-after"]
            .into_iter()
            .filter(|name| !seen.contains(name))
            .collect();
        if !missing.is_empty() {
            return Err(TemplateError::Headers
                .detail(format!("response_headers missing {}", missing.join(", "))));
        }
        let header =
            |name: &str, value: &str| check_headers(&[(name.into(), value.into())], true).is_ok();
        let mut names = BTreeSet::new();
        if self.headers.len() > MAX_HTTP_HEADERS
            || self.replace.len() > MAX_REPLACED
            || self
                .replace
                .iter()
                .any(|name| !header(name, "") || !names.insert(name))
        {
            return Err(TemplateError::Headers.detail("too many headers or invalid replace list"));
        }
        for rule in &self.headers {
            if TOKEN_SET_HEADERS.contains(&rule.name.as_str())
                && !matches!(&rule.values, HeaderValues::ListOf(tokens)
                if tokens.iter().all(|token| beta_features(token).is_some_and(|set| set.len() == 1)))
            {
                return Err(TemplateError::Headers
                    .detail(format!("{} requires a list of tokens", rule.name)));
            }
            let values = match &rule.values {
                HeaderValues::Any => &[][..],
                HeaderValues::OneOf(values) | HeaderValues::ListOf(values) => {
                    let mut unique = BTreeSet::new();
                    if values.is_empty() || values.len() > 32 {
                        return Err(TemplateError::Headers
                            .detail(format!("{} requires 1 to 32 values", rule.name)));
                    }
                    for value in values {
                        let item = matches!(rule.values, HeaderValues::ListOf(_));
                        if !unique.insert(value)
                            || (item && (value.contains(',') || value.trim() != value))
                        {
                            return Err(TemplateError::Headers
                                .detail(format!("invalid or duplicate value for {}", rule.name)));
                        }
                    }
                    values
                }
            };
            if !header(&rule.name, "")
                || private.contains(&rule.name)
                || credential_header(&rule.name)
                || !names.insert(&rule.name)
                || values.iter().any(|value| !header(&rule.name, value))
            {
                return Err(TemplateError::Headers.detail(format!(
                    "invalid, private or duplicate request header {:?}",
                    rule.name
                )));
            }
        }
        if resource.tls.is_none() && !self.replace.is_empty() {
            return Err(TemplateError::Tls.detail("replacing credential headers requires HTTPS"));
        }
        if let Some(models) = self.listed_models() {
            let mut unique = BTreeSet::new();
            if models.is_empty()
                || models.len() > MAX_MODELS
                || models
                    .iter()
                    .any(|model| model.is_empty() || model.len() > 256 || !unique.insert(model))
            {
                return Err(TemplateError::Model.detail(format!(
                    "models must list 1 to {MAX_MODELS} distinct names of 1 to 256 bytes"
                )));
            }
        }
        if !self.quirks.is_empty() && self.formats.is_empty() {
            return Err(TemplateError::Profile.detail("quirks require formats"));
        }
        // A model is read from plain JSON: such a body is never encoded.
        let encoded = self
            .headers
            .iter()
            .any(|rule| rule.name == "content-encoding");
        if (self.models.is_some() || self.profile.is_some()) && encoded {
            return Err(TemplateError::Headers
                .detail("model and profile operations cannot accept content-encoding"));
        }
        if let Some(profile) = &self.profile {
            profile.validate(self)?;
        }
        HttpFetchRequest {
            url: format!(
                "{}{literal}{}",
                resource.origin,
                self.queries
                    .first()
                    .map_or_else(String::new, |query| format!("?{query}"))
            ),
            method: self.method.clone(),
            headers: vec![],
            body_base64: String::new(),
            tls: resource.tls.clone(),
            max_response_bytes: self.max_response_bytes,
        }
        .validate()
        .map_err(|error| TemplateError::Malformed.detail(error.0))
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.method == other.method
            && path::overlaps(&self.path, &other.path)
            && (self.queries.is_empty() && other.queries.is_empty()
                || self
                    .queries
                    .iter()
                    .any(|query| other.queries.contains(query)))
    }

    /// The output tokens a matching request may generate, after checking
    /// its caps, headers, model and profile on the exact signed bytes.
    fn check(
        &self,
        request: &HttpFetchRequest,
        body: &[u8],
    ) -> Result<(u64, Option<String>), TemplateError> {
        if body.len() > self.max_request_body_bytes as usize {
            return Err(TemplateError::BodyCap);
        }
        // A metered request cannot pick a smaller response cap: cutting the
        // response short would hide the usage of work the vendor already did.
        if request.max_response_bytes > self.max_response_bytes
            || (self.metered() && request.max_response_bytes != self.max_response_bytes)
        {
            return Err(TemplateError::ResponseCap);
        }
        let mut seen = BTreeSet::new();
        for (name, value) in &request.headers {
            let rule = self
                .headers
                .iter()
                .find(|rule| rule.name == *name)
                .ok_or(TemplateError::Headers)?;
            if !seen.insert(name.as_str()) || !rule.admits(value) {
                return Err(TemplateError::Headers);
            }
        }
        if self
            .headers
            .iter()
            .any(|rule| rule.required && !seen.contains(rule.name.as_str()))
        {
            return Err(TemplateError::Headers);
        }
        if self.models.is_none() && self.profile.is_none() {
            return Ok((0, None));
        }
        if self.profile.as_ref().is_some_and(Profile::listing) {
            return if body.is_empty() {
                Ok((0, None))
            } else {
                Err(TemplateError::Malformed)
            };
        }
        let value = crate::json::unique_json(body).map_err(|_| TemplateError::Malformed)?;
        let object = value.as_object().ok_or(TemplateError::Malformed)?;
        let model = object
            .get("model")
            .and_then(serde_json::Value::as_str)
            .filter(|id| !id.is_empty() && id.len() <= 1024)
            .ok_or(TemplateError::Model)?;
        if self
            .listed_models()
            .is_some_and(|models| !models.iter().any(|m| m == model))
        {
            return Err(TemplateError::Model);
        }
        let cap = self
            .profile
            .as_ref()
            .map_or(Ok(0), |profile| profile.check(object, &betas(request)))?;
        Ok((cap, Some(model.to_owned())))
    }

    /// Whether a buyer's gateway forwards an incoming header: a listed one
    /// must fit its rule, an unlisted one is dropped unless it would change
    /// what the vendor does, which is refused before signing.
    pub fn forward(&self, name: &str, value: &str) -> Result<bool, TemplateError> {
        match self.headers.iter().find(|rule| rule.name == name) {
            Some(rule) if rule.admits(value) => Ok(true),
            // A client's default content negotiation (`accept: */*`) is
            // dropped; the operation's own value applies.
            Some(_) if matches!(name, "accept" | "accept-encoding") => Ok(false),
            Some(_) => Err(TemplateError::Headers),
            None if self
                .profile
                .as_ref()
                .is_some_and(|profile| profile.semantic_header(name)) =>
            {
                Err(TemplateError::Headers)
            }
            None => Ok(false),
        }
    }
}

/// The features a request's `anthropic-beta` header names.
fn betas(request: &HttpFetchRequest) -> BTreeSet<&str> {
    request
        .headers
        .iter()
        .filter(|(name, _)| name == "anthropic-beta")
        .find_map(|(_, value)| beta_features(value))
        .unwrap_or_default()
}

fn beta_features(value: &str) -> Option<BTreeSet<&str>> {
    let mut features = BTreeSet::new();
    for feature in value.split(',').map(str::trim) {
        if feature.is_empty()
            || !feature
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !features.insert(feature)
        {
            return None;
        }
    }
    Some(features)
}

/// A token set's value as it is signed: its tokens sorted, comma-separated.
#[cfg(feature = "compression")]
fn normalised_set(value: &str) -> String {
    let mut tokens: Vec<&str> = value.split(',').map(str::trim).collect();
    tokens.sort_unstable();
    tokens.join(",")
}

impl HeaderRule {
    fn admits(&self, value: &str) -> bool {
        (!TOKEN_SET_HEADERS.contains(&self.name.as_str())
            || matches!(self.values, HeaderValues::ListOf(_)))
            && self.values.admits(value)
    }
}

impl HeaderValues {
    pub fn admits(&self, value: &str) -> bool {
        match self {
            Self::Any => true,
            Self::OneOf(values) => values.iter().any(|allowed| allowed == value),
            Self::ListOf(values) => {
                let mut seen = BTreeSet::new();
                value.split(',').map(str::trim).all(|item| {
                    !item.is_empty() && seen.insert(item) && values.iter().any(|v| v == item)
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    const ORIGIN: &str = "https://api.vendor.test";

    fn resource(operations: Vec<Operation>) -> HttpResource {
        HttpResource {
            origin: ORIGIN.into(),
            tls: Some(HttpTls {
                roots: HttpTrustRoots::WebPki,
                spki_sha256: vec![],
            }),
            operations,
        }
    }

    fn invalid(operations: Vec<Operation>) -> TemplateError {
        resource(operations).validate().unwrap_err().reason
    }

    fn chat() -> Operation {
        let mut operation = Operation::profiled(
            "/v1/chat/completions",
            Profile::OpenaiChatV1 {
                max_output_tokens: 64,
            },
            4096,
        );
        operation.replace = vec!["authorization".into()];
        operation
    }

    fn request(path: &str, headers: &[(&str, &str)], body: &str) -> HttpFetchRequest {
        HttpFetchRequest {
            url: format!("{ORIGIN}{path}"),
            method: "POST".into(),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).into(), (*value).into()))
                .collect(),
            body_base64: base64::engine::general_purpose::STANDARD.encode(body),
            tls: Some(HttpTls {
                roots: HttpTrustRoots::WebPki,
                spki_sha256: vec![],
            }),
            max_response_bytes: MAX_HTTP_RESPONSE_BYTES,
        }
    }

    #[test]
    fn overlapping_operations_are_refused() {
        let mut segment = Operation::plain("POST", "/v1/{segment}/completions", 64, &[]);
        assert_eq!(
            invalid(vec![chat(), segment.clone()]),
            TemplateError::Overlap
        );
        // A distinct method or query does not overlap.
        segment.method = "PUT".into();
        assert_eq!(resource(vec![chat(), segment.clone()]).validate(), Ok(()));
        let mut queried = Operation::plain("POST", "/v1/chat/completions", 64, &[]);
        queried.queries = vec!["beta=true".into()];
        assert_eq!(resource(vec![chat(), queried]).validate(), Ok(()));
    }

    #[test]
    fn credential_headers_are_only_replaced() {
        for name in [
            "traceparent",
            "tracestate",
            "openai-organization",
            "openai-project",
        ] {
            let op = Operation::plain("GET", "/", 0, &[name]);
            assert_eq!(invalid(vec![op]), TemplateError::Headers);
        }
        for name in [
            "traceparent",
            "via",
            "anthropic-organization-id",
            "set-cookie",
        ] {
            let mut op = chat();
            op.response_headers.push(name.into());
            assert_eq!(invalid(vec![op]), TemplateError::Headers);
        }
        for name in ["traceparent", "tracestate"] {
            let mut op = chat();
            op.replace = vec![name.into()];
            assert_eq!(invalid(vec![op]), TemplateError::Headers);
        }
        let mut owner = chat();
        owner.replace.push("x-private-project".into());
        let borrower = Operation::plain("GET", "/other", 0, &["x-private-project"]);
        assert_eq!(invalid(vec![owner, borrower]), TemplateError::Headers);
        // A credential header cannot be a buyer header rule, nor can a
        // reserved one be replaced, nor can a credential go over plain HTTP.
        let mut listed = chat();
        listed.headers.push(HeaderRule {
            name: "x-api-key".into(),
            values: HeaderValues::Any,
            required: false,
        });
        assert_eq!(invalid(vec![listed]), TemplateError::Headers);
        let mut reserved = chat();
        reserved.replace = vec!["host".into()];
        assert_eq!(invalid(vec![reserved]), TemplateError::Headers);
        let mut plain = resource(vec![chat()]);
        plain.origin = "http://api.vendor.test".into();
        plain.tls = None;
        assert_eq!(plain.validate().unwrap_err().reason, TemplateError::Tls);
        assert!(resource(vec![chat()]).account_backed());
        assert!(!resource(vec![Operation::plain("GET", "/", 0, &[])]).account_backed());
    }

    #[test]
    fn the_header_policy_is_exact() {
        let terms = resource(vec![chat()]);
        assert_eq!(terms.validate(), Ok(()));
        let body = r#"{"model":"m","max_tokens":8}"#;
        let json = ("content-type", "application/json");
        let identity = ("accept-encoding", "identity");
        assert_eq!(
            terms
                .select(&request("/v1/chat/completions", &[json, identity], body))
                .map(|s| s.output_cap),
            Ok(8)
        );
        for headers in [
            // Missing a required header, an unlisted header, a value off the
            // list, a repeated header and a buyer credential.
            &[][..],
            &[json],
            &[json, ("x-trace", "1")],
            &[("content-type", "text/plain")],
            &[json, json],
            &[json, ("authorization", "Bearer buyer")],
        ] {
            assert_eq!(
                terms.select(&request("/v1/chat/completions", headers, body)),
                Err(TemplateError::Headers),
                "{headers:?}"
            );
        }
    }

    #[test]
    fn a_list_value_names_each_allowed_item_once() {
        let values = HeaderValues::ListOf(vec!["a".into(), "b".into()]);
        assert!(values.admits("a, b"));
        assert!(!values.admits("a, a"));
        assert!(!values.admits("a, c"));
        assert!(!values.admits(""));
    }

    /// A gateway drops incidental SDK headers, forwards listed ones and
    /// refuses an unlisted header that changes what the vendor does.
    #[test]
    fn a_gateway_forwards_only_what_the_operation_lists() {
        let operation = Operation::profiled(
            "/v1/messages",
            Profile::AnthropicMessagesV1 {
                max_output_tokens: 8,
            },
            4096,
        );
        assert_eq!(operation.forward("accept", "text/event-stream"), Ok(true));
        assert_eq!(operation.forward("accept", "*/*"), Ok(false));
        assert_eq!(operation.forward("x-stainless-os", "Linux"), Ok(false));
        assert_eq!(
            operation.forward("anthropic-beta", "web-search"),
            Err(TemplateError::Headers)
        );
        assert_eq!(
            operation.forward("anthropic-version", "2020-01-01"),
            Err(TemplateError::Headers)
        );
    }

    #[test]
    fn a_metered_request_signs_the_operation_response_cap() {
        let terms = resource(vec![chat()]);
        let mut capped = request(
            "/v1/chat/completions",
            &[("content-type", "application/json")],
            r#"{"max_tokens":8}"#,
        );
        capped.max_response_bytes = 1024;
        assert_eq!(terms.select(&capped), Err(TemplateError::ResponseCap));
    }

    #[cfg(feature = "compression")]
    #[test]
    fn prepare_completes_the_request_under_its_operation() {
        let terms = resource(vec![chat()]);
        let mut request = request(
            "/v1/chat/completions",
            &[],
            r#"{"model":"m","stream":true}"#,
        );
        let selected = terms.prepare(&mut request).unwrap();
        assert_eq!(selected.output_cap, 64);
        assert_eq!(
            request.headers,
            [
                ("content-type".to_owned(), "application/json".to_owned()),
                ("accept-encoding".into(), "identity".into())
            ]
        );
        let body: serde_json::Value = serde_json::from_slice(&request.body().unwrap()).unwrap();
        assert_eq!(body["max_tokens"], 64);
        assert_eq!(body["stream_options"]["include_usage"], true);
    }

    fn json() -> (&'static str, &'static str) {
        ("content-type", "application/json")
    }

    #[test]
    fn queries_are_exact_on_their_operation() {
        let mut operation = chat();
        let body = r#"{"model":"m","max_tokens":4}"#;
        let raw = request(
            "/v1/chat/completions?format=raw",
            &[json(), ("accept-encoding", "identity")],
            body,
        );
        assert_eq!(
            resource(vec![operation.clone()]).select(&raw),
            Err(TemplateError::PathMethod)
        );
        operation.queries = vec!["format=raw".into()];
        let terms = resource(vec![operation]);
        assert_eq!(terms.select(&raw).map(|s| s.output_cap), Ok(4));
        for suffix in ["", "?format=other", "?format=raw&extra=1", "?format=%72aw"] {
            let other = request(
                &format!("/v1/chat/completions{suffix}"),
                &[json(), ("accept-encoding", "identity")],
                body,
            );
            assert_eq!(
                terms.select(&other),
                Err(TemplateError::PathMethod),
                "{suffix}"
            );
        }
    }

    #[test]
    fn the_destination_is_exact() {
        let terms = resource(vec![chat()]);
        let signed = request(
            "/v1/chat/completions",
            &[json(), ("accept-encoding", "identity")],
            r#"{"max_tokens":4}"#,
        );
        for (altered, expected) in [
            (
                HttpFetchRequest {
                    url: "https://elsewhere.test/v1/chat/completions".into(),
                    ..signed.clone()
                },
                TemplateError::Origin,
            ),
            (
                HttpFetchRequest {
                    method: "GET".into(),
                    ..signed.clone()
                },
                TemplateError::PathMethod,
            ),
            (
                HttpFetchRequest {
                    tls: Some(HttpTls {
                        roots: HttpTrustRoots::Certificates {
                            der_base64: vec!["AA==".into()],
                        },
                        spki_sha256: vec![],
                    }),
                    ..signed.clone()
                },
                TemplateError::Tls,
            ),
        ] {
            assert_eq!(terms.select(&altered), Err(expected));
        }
    }

    #[test]
    fn generation_bounds_are_explicit_and_unique() {
        let terms = resource(vec![chat()]);
        for (body, expected) in [
            (
                r#"{"model":"m","stream":true}"#,
                TemplateError::GenerationCap,
            ),
            (
                r#"{"model":"m","max_tokens":65}"#,
                TemplateError::GenerationOutOfBounds {
                    requested: 65,
                    allowed: 64,
                },
            ),
            (
                r#"{"model":"m","max_tokens":0}"#,
                TemplateError::GenerationOutOfBounds {
                    requested: 0,
                    allowed: 64,
                },
            ),
            (
                r#"{"model":"m","max_tokens":4,"n":2}"#,
                TemplateError::GenerationCap,
            ),
            (
                r#"{"model":"m","max_tokens":4,"max_completion_tokens":8}"#,
                TemplateError::GenerationCap,
            ),
            (
                r#"{"model":"m","max_tokens":4,"stream":true}"#,
                TemplateError::StreamUsage,
            ),
            (
                r#"{"model":"m","max_tokens":1000000,"max_tokens":4}"#,
                TemplateError::Malformed,
            ),
        ] {
            let signed = request(
                "/v1/chat/completions",
                &[json(), ("accept-encoding", "identity")],
                body,
            );
            assert_eq!(terms.select(&signed), Err(expected), "{body}");
        }
        // A client told only "invalid" cannot tell which number to change.
        assert_eq!(
            TemplateError::GenerationOutOfBounds {
                requested: 16384,
                allowed: 4096
            }
            .to_string(),
            "invalid generation bound: the request asks for 16384 output tokens; \
             the operation allows 1 to 4096"
        );
    }

    #[cfg(feature = "compression")]
    #[test]
    fn chat_checks_account_side_effects_before_and_after_preparation() {
        let terms = resource(vec![chat()]);
        for field in [
            r#""store":true"#,
            r#""service_tier":"priority""#,
            r#""web_search_options":{}"#,
            r#""tools":[{"type":"web_search"}]"#,
        ] {
            let body = format!(r#"{{"model":"m","max_tokens":4,{field}}}"#);
            let mut signed = request(
                "/v1/chat/completions",
                &[json(), ("accept-encoding", "identity")],
                &body,
            );
            assert!(terms.select(&signed).is_err(), "{field}");
            assert!(terms.prepare(&mut signed).is_err(), "{field}");
        }
    }

    #[test]
    fn chat_only_sells_text_output() {
        let terms = resource(vec![chat()]);
        for (options, allowed) in [
            (serde_json::json!({}), true),
            (serde_json::json!({"modalities":"text"}), false),
            (serde_json::json!({"modalities":["text"]}), true),
            (serde_json::json!({"modalities":["audio"]}), false),
            (serde_json::json!({"modalities":["text","audio"]}), false),
            (
                serde_json::json!({"audio":{"voice":"alloy","format":"wav"}}),
                false,
            ),
        ] {
            let mut body = serde_json::json!({"model":"m","max_tokens":4});
            body.as_object_mut()
                .unwrap()
                .extend(options.as_object().unwrap().clone());
            let signed = request(
                "/v1/chat/completions",
                &[json(), ("accept-encoding", "identity")],
                &body.to_string(),
            );
            assert_eq!(terms.select(&signed).is_ok(), allowed);
            #[cfg(feature = "compression")]
            assert_eq!(terms.prepare(&mut signed.clone()).is_ok(), allowed);
        }
    }

    #[test]
    fn messages_pins_version_and_accepts_any_subset_of_the_signed_betas() {
        let mut op = Operation::profiled(
            "/messages",
            Profile::AnthropicMessagesV1 {
                max_output_tokens: 8,
            },
            4096,
        );
        let beta = |values| HeaderRule {
            name: "anthropic-beta".into(),
            required: false,
            values,
        };
        // A list of exact combinations, or an item that is not one token,
        // is the wrong shape.
        for wrong in [
            HeaderValues::OneOf(vec!["a,b".into(), "c".into()]),
            HeaderValues::ListOf(vec!["a,b".into()]),
            HeaderValues::ListOf(vec!["a b".into()]),
            HeaderValues::Any,
        ] {
            let mut op = op.clone();
            op.headers.push(beta(wrong));
            assert_eq!(invalid(vec![op]), TemplateError::Headers);
        }
        op.headers.push(beta(HeaderValues::ListOf(vec![
            "a".into(),
            "b".into(),
            "c".into(),
        ])));
        assert!(resource(vec![op.clone()]).validate().is_ok());
        for allowed in ["b, a", "a", "c,a", "c,b,a"] {
            assert_eq!(op.forward("anthropic-beta", allowed), Ok(true), "{allowed}");
        }
        for forbidden in ["a,d", "d", "a,b,b", "", "a,,b"] {
            assert_eq!(
                op.forward("anthropic-beta", forbidden),
                Err(TemplateError::Headers),
                "{forbidden}"
            );
        }
        // The signed request carries the normalised set.
        #[cfg(feature = "compression")]
        {
            let terms = resource(vec![op.clone()]);
            let mut signed = request(
                "/messages",
                &[
                    json(),
                    ("anthropic-beta", "c, a"),
                    ("anthropic-version", crate::profile::ANTHROPIC_VERSION),
                ],
                r#"{"model":"m","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#,
            );
            terms.prepare(&mut signed).unwrap();
            assert!(
                signed
                    .headers
                    .contains(&("anthropic-beta".into(), "a,c".into())),
                "{:?}",
                signed.headers
            );
        }
        let version = op
            .headers
            .iter_mut()
            .find(|r| r.name == "anthropic-version")
            .unwrap();
        version.required = false;
        assert_eq!(invalid(vec![op.clone()]), TemplateError::Headers);
        op.headers.retain(|r| r.name != "anthropic-version");
        assert_eq!(invalid(vec![op]), TemplateError::Headers);
    }

    #[test]
    fn every_operation_requires_content_type_encoding_and_retry_after_in_its_allowlist() {
        for name in ["content-type", "content-encoding", "retry-after"] {
            let mut metered = chat();
            metered.response_headers.retain(|h| h != name);
            let error = resource(vec![metered]).validate().unwrap_err();
            assert_eq!(error.reason, TemplateError::Headers);
            assert!(error.to_string().contains(name), "{error}");
            let mut plain = Operation::plain("GET", "/", 0, &[]);
            plain.response_headers.retain(|h| h != name);
            assert_eq!(invalid(vec![plain]), TemplateError::Headers);
        }
    }

    #[test]
    fn generation_requires_identity_even_with_custom_header_rules() {
        let signed = request(
            "/v1/chat/completions",
            &[json()],
            r#"{"model":"m","max_tokens":4}"#,
        );
        assert_eq!(
            resource(vec![chat()]).select(&signed),
            Err(TemplateError::Headers)
        );
        for name in ["accept", "accept-encoding"] {
            let mut op = chat();
            op.headers
                .iter_mut()
                .find(|rule| rule.name == name)
                .unwrap()
                .values = HeaderValues::Any;
            assert_eq!(invalid(vec![op]), TemplateError::Headers);
        }
    }

    #[test]
    fn models_are_exact_and_bounded() {
        let mut operation = chat();
        operation.models = Some(vec!["model-a".into(), "model-b".into()].into());
        let terms = resource(vec![operation.clone()]);
        let select = |body: &str| {
            terms.select(&request(
                "/v1/chat/completions",
                &[json(), ("accept-encoding", "identity")],
                body,
            ))
        };
        assert_eq!(
            select(r#"{"model":"model-a","max_tokens":4}"#).map(|s| s.output_cap),
            Ok(4)
        );
        for body in [
            r#"{"model":"other","max_tokens":4}"#,
            r#"{"max_tokens":4}"#,
            r#"{"model":4,"max_tokens":4}"#,
        ] {
            assert_eq!(select(body), Err(TemplateError::Model), "{body}");
        }
        assert_eq!(
            select(r#"{"model":"other","model":"model-a","max_tokens":4}"#),
            Err(TemplateError::Malformed)
        );
        for models in [
            vec!["model-a".to_owned(), "model-a".to_owned()],
            vec![String::new()],
            vec!["x".repeat(257)],
            (0..129).map(|i| format!("model-{i}")).collect(),
        ] {
            let mut op = operation.clone();
            op.models = Some(models.into());
            assert_eq!(invalid(vec![op]), TemplateError::Model);
        }
    }

    /// A metered Messages operation admits only client tools. It refuses
    /// every server tool, which runs in the owner's account, and tool types
    /// it does not know.
    #[test]
    fn messages_refuse_fee_bearing_server_tools() {
        use serde_json::json;
        let mut messages = Operation::profiled(
            "/v1/messages",
            Profile::AnthropicMessagesV1 {
                max_output_tokens: 16,
            },
            4096,
        );
        messages.replace = vec!["x-api-key".into()];
        let terms = resource(vec![messages]);
        let fee = |tool| Err(TemplateError::FeeBearingTool(tool));
        for (tool, expected) in [
            (json!({"name":"lookup","input_schema":{}}), Ok(4)),
            (
                json!({"type":"custom","name":"lookup","input_schema":{}}),
                Ok(4),
            ),
            (json!({"type":"bash_20250124","name":"bash"}), Ok(4)),
            (
                json!({"type":"text_editor_20250728","name":"str_replace_based_edit_tool"}),
                Ok(4),
            ),
            (
                json!({"type":"computer_toolset_20260801","name":"computer"}),
                Ok(4),
            ),
            (json!({"type":"memory_20250818","name":"memory"}), Ok(4)),
            (json!({"type":"wait_20261101","name":"wait"}), Ok(4)),
            // Exact names: a beta version, an unknown version of a client
            // tool, and a tool the schema does not place on the caller's side.
            (
                json!({"type":"computer_20250124","name":"computer"}),
                fee(FeeBearingTool::Unrecognised),
            ),
            (
                json!({"type":"bash_20991231","name":"bash"}),
                fee(FeeBearingTool::Unrecognised),
            ),
            (
                json!({"type":"browser_toolset_20260801","name":"browser"}),
                fee(FeeBearingTool::Unrecognised),
            ),
            (
                json!({"type":"web_fetch_20250910","name":"web_fetch"}),
                fee(FeeBearingTool::ServerTool),
            ),
            (
                json!({"type":"tool_search_tool_bm25_20251119","name":"tool_search"}),
                fee(FeeBearingTool::ServerTool),
            ),
            (
                json!({"type":"web_search_20250305","name":"web_search"}),
                fee(FeeBearingTool::WebSearch),
            ),
            (
                json!({"type":"code_execution_20250825","name":"code_execution"}),
                fee(FeeBearingTool::CodeExecution),
            ),
            (
                json!({"type":"future_tool_20990101","name":"x"}),
                fee(FeeBearingTool::Unrecognised),
            ),
        ] {
            let body = json!({"model":"m","max_tokens":4,"messages":[],"tools":[tool.clone()]})
                .to_string();
            let signed = request(
                "/v1/messages",
                &[
                    json(),
                    ("accept-encoding", "identity"),
                    ("anthropic-version", crate::profile::ANTHROPIC_VERSION),
                ],
                &body,
            );
            assert_eq!(
                terms.select(&signed).map(|s| s.output_cap),
                expected,
                "{tool}"
            );
        }
    }

    /// A metered Messages operation refuses every reference to an object held
    /// by the owner's workspace, wherever content blocks nest, and accepts
    /// inline documents and images and a caller's own schemas and inputs.
    #[test]
    fn messages_refuse_references_to_workspace_objects() {
        use serde_json::{Value, json};
        let mut messages = Operation::profiled(
            "/v1/messages",
            Profile::AnthropicMessagesV1 {
                max_output_tokens: 16,
            },
            4096,
        );
        messages.replace = vec!["x-api-key".into()];
        let terms = resource(vec![messages]);
        let select = |extra: Value| {
            let mut body = json!({"model":"m","max_tokens":4,"messages":[]});
            body.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            terms
                .select(&request(
                    "/v1/messages",
                    &[
                        json(),
                        ("accept-encoding", "identity"),
                        ("anthropic-version", crate::profile::ANTHROPIC_VERSION),
                    ],
                    &body.to_string(),
                ))
                .map(|s| s.output_cap)
        };
        let user = |content: Value| json!({"messages":[{"role":"user","content":content}]});
        let file = json!({"type":"file","file_id":"file_011"});
        let held = Err(TemplateError::Fixed(Fixed::AccountState));
        for (extra, expected) in [
            (user(json!([{"type":"document","source":file}])), held),
            (user(json!([{"type":"image","source":file}])), held),
            (
                user(json!([{"type":"container_upload","file_id":"file_011"}])),
                held,
            ),
            (
                user(
                    json!([{"type":"tool_result","tool_use_id":"toolu_1","content":[
                        {"type":"document","source":file}
                    ]}]),
                ),
                held,
            ),
            (
                user(
                    json!([{"type":"document","source":{"type":"content","content":[
                        {"type":"image","source":file}
                    ]}}]),
                ),
                held,
            ),
            (
                json!({"messages":[{"role":"assistant","content":[
                    {"type":"code_execution_tool_result","tool_use_id":"srvtoolu_1","content":{
                        "type":"code_execution_result","stdout":"","stderr":"","return_code":0,
                        "content":[{"type":"code_execution_output","file_id":"file_011"}]
                    }}
                ]}]}),
                held,
            ),
            (
                json!({"messages":[{"role":"assistant","content":[
                    {"type":"bash_code_execution_tool_result","tool_use_id":"srvtoolu_1","content":{
                        "type":"bash_code_execution_result","stdout":"","stderr":"","return_code":0,
                        "content":[{"type":"bash_code_execution_output","file_id":"file_011"}]
                    }}
                ]}]}),
                held,
            ),
            // A `file_id` or a `file` source at any block type.
            (
                user(json!([{"type":"text","text":"x","file_id":"file_011"}])),
                held,
            ),
            (
                user(json!([{"type":"search_result","source":file,"title":"t","content":[]}])),
                held,
            ),
            // Inline documents and images, and the caller's own schema and
            // tool input, name nothing the workspace holds.
            (
                user(json!([
                    {"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}},
                    {"type":"document","source":{"type":"text","media_type":"text/plain","data":"notes"}},
                    {"type":"document","source":{"type":"url","url":"https://example.test/a.pdf"}},
                    {"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0K"}},
                    {"type":"image","source":{"type":"url","url":"https://example.test/a.png"}},
                ])),
                Ok(4),
            ),
            (
                json!({
                    "tools":[{"name":"attach","input_schema":{"type":"object","properties":{
                        "file_id":{"type":"string"},"container":{"type":"string"}
                    }}}],
                    "messages":[
                        {"role":"user","content":"attach it"},
                        {"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"attach",
                            "input":{"file_id":"file_011","container":"c"}}]},
                        {"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"done"}]}
                    ]
                }),
                Ok(4),
            ),
        ] {
            assert_eq!(select(extra.clone()), expected, "{extra}");
        }
    }

    /// A Messages request sets only fields priced in tokens that name
    /// nothing the owner's workspace holds.
    #[test]
    fn messages_admit_only_listed_fields() {
        use serde_json::{Value, json};
        let mut messages = Operation::profiled(
            "/v1/messages",
            Profile::AnthropicMessagesV1 {
                max_output_tokens: 16,
            },
            4096,
        );
        messages.replace = vec!["x-api-key".into()];
        let terms = resource(vec![messages]);
        let select = |key: &str, value: Value| {
            let mut body = json!({"model":"m","max_tokens":4,"messages":[]});
            body.as_object_mut().unwrap().insert(key.into(), value);
            terms
                .select(&request(
                    "/v1/messages",
                    &[
                        json(),
                        ("accept-encoding", "identity"),
                        ("anthropic-version", crate::profile::ANTHROPIC_VERSION),
                    ],
                    &body.to_string(),
                ))
                .map(|s| s.output_cap)
        };
        for (key, value) in [
            ("system", json!("be brief")),
            ("stop_sequences", json!(["END"])),
            ("stream", json!(true)),
            ("temperature", json!(0.5)),
            ("top_p", json!(0.9)),
            ("top_k", json!(5)),
            ("tools", json!([])),
            ("tool_choice", json!({"type":"auto"})),
            ("metadata", json!({"user_id":"session"})),
            ("thinking", json!({"type":"adaptive"})),
            ("cache_control", json!({"type":"ephemeral"})),
            ("output_config", json!({"effort":"low"})),
        ] {
            assert_eq!(select(key, value), Ok(4), "{key}");
        }
        let field = Err(TemplateError::Fixed(Fixed::Field));
        for (key, value) in [
            ("container", json!("container_011")),
            (
                "container",
                json!({"skills":[{"type":"custom","skill_id":"skill_011","version":"latest"}]}),
            ),
            ("diagnostics", json!({"previous_message_id":"msg_011"})),
            ("diagnostics", json!({"previous_message_id":null})),
            ("speed", json!("fast")),
            ("inference_geo", json!("us")),
            ("service_tier", json!("auto")),
            ("user_profile_id", json!("uprof_011")),
            ("workspace_id", json!("wrkspc_011")),
            ("mcp_servers", json!([])),
        ] {
            assert_eq!(select(key, value.clone()), field, "{key} {value}");
        }
    }

    /// A beta's fields are admitted only on a request whose `anthropic-beta`
    /// header, which the operation must allow, names that beta. Claude Code's
    /// captured request sets `context_management`.
    #[test]
    fn messages_admit_beta_fields_only_with_their_allowed_beta() {
        const CLAUDE_CODE: &str =
            include_str!("../../adaptors/tests/fixtures/agents/claude-code-messages.json");
        const BETAS: &str =
            "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27";
        let operation = |betas: Option<&str>| {
            let mut messages = Operation::profiled(
                "/v1/messages",
                Profile::AnthropicMessagesV1 {
                    max_output_tokens: 128_000,
                },
                64 * 1024,
            );
            messages.replace = vec!["x-api-key".into()];
            if let Some(betas) = betas {
                messages.headers.push(HeaderRule {
                    name: "anthropic-beta".into(),
                    required: false,
                    values: HeaderValues::ListOf(betas.split(',').map(Into::into).collect()),
                });
            }
            resource(vec![messages])
        };
        let select = |terms: &HttpResource, beta: Option<&str>| {
            let mut headers = vec![
                json(),
                ("accept-encoding", "identity"),
                ("anthropic-version", crate::profile::ANTHROPIC_VERSION),
            ];
            headers.extend(beta.map(|beta| ("anthropic-beta", beta)));
            terms
                .select(&request("/v1/messages", &headers, CLAUDE_CODE))
                .map(|s| s.output_cap)
        };
        let claude_code = operation(Some(BETAS));
        assert!(claude_code.validate().is_ok());
        assert_eq!(select(&claude_code, Some(BETAS)), Ok(128_000));
        let field = Err(TemplateError::Fixed(Fixed::Field));
        assert_eq!(select(&claude_code, None), field);
        let plain = operation(None);
        assert_eq!(select(&plain, None), field);
        assert_eq!(select(&plain, Some(BETAS)), Err(TemplateError::Headers));
        let other = operation(Some("claude-code-20250219"));
        assert_eq!(select(&other, Some("claude-code-20250219")), field);
    }

    /// Only the default 5-minute cache lifetime is admitted, wherever a
    /// `cache_control` sits: top level, a tool, a system or message block.
    #[test]
    fn messages_refuse_a_cache_lifetime_other_than_five_minutes() {
        use serde_json::{Value, json};
        let mut messages = Operation::profiled(
            "/v1/messages",
            Profile::AnthropicMessagesV1 {
                max_output_tokens: 16,
            },
            4096,
        );
        messages.replace = vec!["x-api-key".into()];
        let terms = resource(vec![messages]);
        let select = |control: Value| {
            let block = json!({"type":"text","text":"hi","cache_control":control});
            [
                json!({"cache_control":control}),
                json!({"tools":[{"name":"t","input_schema":{},"cache_control":control}]}),
                json!({"system":[block]}),
                json!({"messages":[{"role":"user","content":[block]}]}),
                json!({"messages":[{"role":"user","content":[{"type":"tool_result",
                    "tool_use_id":"toolu_1","content":[block]}]}]}),
            ]
            .map(|extra| {
                let mut body = json!({"model":"m","max_tokens":4,"messages":[]});
                body.as_object_mut()
                    .unwrap()
                    .extend(extra.as_object().unwrap().clone());
                terms
                    .select(&request(
                        "/v1/messages",
                        &[
                            json(),
                            ("accept-encoding", "identity"),
                            ("anthropic-version", crate::profile::ANTHROPIC_VERSION),
                        ],
                        &body.to_string(),
                    ))
                    .map(|s| s.output_cap)
            })
        };
        for control in [
            json!({"type":"ephemeral"}),
            json!({"type":"ephemeral","ttl":"5m"}),
        ] {
            assert_eq!(select(control.clone()), [Ok(4); 5], "{control}");
        }
        let ttl = Err(TemplateError::Fixed(Fixed::CacheTtl));
        for control in [
            json!({"type":"ephemeral","ttl":"1h"}),
            json!({"type":"ephemeral","ttl":null}),
            json!({"type":"ephemeral","ttl":300}),
        ] {
            assert_eq!(select(control.clone()), [ttl; 5], "{control}");
        }
    }

    /// A buyer may compress a body before signing; preparation decodes it so
    /// the seller reads the model and cap from plain JSON.
    #[cfg(feature = "compression")]
    #[test]
    fn prepare_decodes_a_compressed_body_and_refuses_an_unknown_encoding() {
        let terms = resource(vec![chat()]);
        let body = br#"{"model":"m","max_tokens":4}"#;
        let mut compressed = request(
            "/v1/chat/completions",
            &[json(), ("accept-encoding", "identity")],
            "",
        );
        compressed
            .headers
            .push(("content-encoding".into(), "zstd".into()));
        compressed.body_base64 = base64::engine::general_purpose::STANDARD
            .encode(zstd::stream::encode_all(body.as_slice(), 1).unwrap());
        let mut prepared = compressed.clone();
        assert_eq!(terms.prepare(&mut prepared).map(|s| s.output_cap), Ok(4));
        assert!(
            prepared
                .headers
                .iter()
                .all(|(name, _)| name != "content-encoding")
        );
        // A signed compressed body is not plain JSON.
        assert_eq!(terms.select(&compressed), Err(TemplateError::Headers));
        compressed
            .headers
            .iter_mut()
            .find(|(n, _)| n == "content-encoding")
            .unwrap()
            .1 = "unknown".into();
        let before = compressed.clone();
        assert_eq!(
            terms.prepare(&mut compressed),
            Err(TemplateError::Malformed)
        );
        assert_eq!(compressed, before);
    }

    /// An unprofiled model operation that does not sign a request encoding
    /// gets the decoded body too; a body that decodes past the request
    /// bound is refused.
    #[cfg(feature = "compression")]
    #[test]
    fn prepare_decodes_for_a_plain_model_operation_and_bounds_decompression() {
        use std::io::Write as _;
        let mut plain = Operation::plain("POST", "/v1/chat/completions", 4096, &["content-type"]);
        plain.models = Some(ModelPolicy::Any);
        let terms = resource(vec![plain]);
        let gzip = |body: &[u8]| {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(body).unwrap();
            encoder.finish().unwrap()
        };
        let compressed = |bytes: Vec<u8>| {
            let mut request = request("/v1/chat/completions", &[json()], "");
            request
                .headers
                .push(("content-encoding".into(), "gzip".into()));
            request.body_base64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            request
        };
        let body = br#"{"model":"m","messages":[]}"#;
        let mut prepared = compressed(gzip(body));
        assert_eq!(
            terms.prepare(&mut prepared).map(|s| s.model),
            Ok(Some("m".into()))
        );
        assert_eq!(
            prepared.headers,
            [("content-type".into(), "application/json".into())]
        );
        assert_eq!(prepared.body().unwrap(), body);
        let mut bomb = compressed(gzip(&vec![
            b' ';
            crate::http::MAX_FETCH_REQUEST_BODY_BYTES + 1
        ]));
        assert_eq!(terms.prepare(&mut bomb), Err(TemplateError::Malformed));
    }
}
