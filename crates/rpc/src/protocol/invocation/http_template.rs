//! Where a signed HTTP request may go: the TLS terms of a request and the
//! route terms of an HTTP resource. A paid offer for an HTTP resource signs
//! its template, so a buyer is held to the same origin, port, paths and TLS
//! terms as a friend with a grant.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
pub struct HttpTemplate {
    /// Scheme, host and port.
    pub origin: String,
    /// Exact paths, each with at most one `{segment}` standing for one
    /// canonical path segment.
    pub paths: Vec<String>,
    /// Exact serialized queries required on listed paths. Other paths are query-free.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub queries: BTreeMap<String, Vec<String>>,
    pub methods: Vec<String>,
    /// Present exactly when the origin is HTTPS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<HttpTls>,
    pub max_response_bytes: u32,
}

#[cfg(feature = "fetch")]
mod checks {
    use super::HttpTemplate;
    use crate::http_fetch::{HttpFetchRequest, MAX_HTTP_RESPONSE_BYTES, credential_header, path};
    use crate::protocol::invocation::fetch::TemplateError;

    impl HttpTemplate {
        pub fn validate(&self) -> Result<(), TemplateError> {
            let url = url::Url::parse(&self.origin).map_err(|_| TemplateError::Origin)?;
            if !matches!(url.scheme(), "https" | "http")
                || url.origin().ascii_serialization() != self.origin
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err(TemplateError::Origin);
            }
            if (url.scheme() == "https") != self.tls.is_some() {
                return Err(TemplateError::Tls);
            }
            if let Some(tls) = &self.tls {
                tls.validate()?;
            }
            if self.paths.is_empty()
                || self.paths.len() > 32
                || self.methods.is_empty()
                || self.methods.len() > 7
                || self.paths.iter().any(|p| {
                    p.starts_with("//")
                        || p.contains(['?', '#', '\\'])
                        || path::validate_scope(p).is_err()
                })
                || self.methods.iter().any(|m| {
                    !matches!(
                        m.as_str(),
                        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                    )
                })
            {
                return Err(TemplateError::PathMethod);
            }
            if self
                .queries
                .values()
                .flatten()
                .map(String::len)
                .sum::<usize>()
                > 16 * 1024
            {
                return Err(TemplateError::PathMethod);
            }
            for (path, queries) in &self.queries {
                if !self.paths.contains(path) || queries.is_empty() || queries.len() > 32 {
                    return Err(TemplateError::PathMethod);
                }
                let literal = path.replace("{segment}", "segment");
                for query in queries {
                    let target = format!("{}{literal}?{query}", self.origin);
                    if query.is_empty() || target.len() > 8192 {
                        return Err(TemplateError::PathMethod);
                    }
                    let url = url::Url::parse(&target).map_err(|_| TemplateError::PathMethod)?;
                    if url.path() != literal
                        || url.query() != Some(query)
                        || url.fragment().is_some()
                    {
                        return Err(TemplateError::PathMethod);
                    }
                }
            }
            if self.max_response_bytes == 0 || self.max_response_bytes > MAX_HTTP_RESPONSE_BYTES {
                return Err(TemplateError::ResponseCap);
            }
            HttpFetchRequest {
                url: format!(
                    "{}{}",
                    self.origin,
                    self.paths[0].replace("{segment}", "segment")
                ),
                method: self.methods[0].clone(),
                headers: vec![],
                body_base64: String::new(),
                tls: self.tls.clone(),
                max_response_bytes: self.max_response_bytes,
            }
            .validate()?;
            Ok(())
        }

        /// The request goes to this origin, a listed path and query, a listed
        /// method, with exactly these TLS terms or none, no credential headers
        /// and a response cap no larger than this one. Returns the listed path
        /// it matched.
        pub fn matches(&self, request: &HttpFetchRequest) -> Result<&str, TemplateError> {
            request.validate()?;
            let url = request.parsed_url()?;
            if url.origin().ascii_serialization() != self.origin {
                return Err(TemplateError::Origin);
            }
            let listed = self
                .paths
                .iter()
                .find(|p| path::matches(p, url.path()))
                .ok_or(TemplateError::PathMethod)?;
            let query_allowed = match (self.queries.get(listed), url.query()) {
                (None, None) => true,
                (Some(allowed), Some(query)) => allowed.iter().any(|value| value == query),
                _ => false,
            };
            if !query_allowed || !self.methods.contains(&request.method) {
                return Err(TemplateError::PathMethod);
            }
            if request.tls != self.tls {
                return Err(TemplateError::Tls);
            }
            if request.headers.iter().any(|(k, _)| credential_header(k)) {
                return Err(TemplateError::Headers);
            }
            if request.max_response_bytes > self.max_response_bytes {
                return Err(TemplateError::ResponseCap);
            }
            Ok(listed)
        }
    }
}
