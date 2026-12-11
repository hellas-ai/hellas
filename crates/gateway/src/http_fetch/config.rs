use super::{connection_headers, wire};
use axum::{body::Bytes, http::HeaderMap};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hellas_fetch::http::{HttpFetchRequest, credential_header};
use hellas_fetch::{HttpTls, HttpTrustRoots};
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpRoute {
    pub path: String,
    pub method: String,
    pub url: String,
    pub tls: Option<HttpTls>,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default = "default_response_bytes")]
    pub max_response_bytes: u32,
    /// Exact model identifiers for this path, when the resource restricts it.
    #[serde(default)]
    pub models: Option<Vec<String>>,
    /// The signed operation this route reaches. Its header rules decide
    /// which incoming headers are forwarded; without one, every end-to-end
    /// header is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<hellas_fetch::resource::Operation>,
}

fn default_response_bytes() -> u32 {
    hellas_fetch::http::MAX_HTTP_RESPONSE_BYTES
}

pub(super) fn public_tls() -> HttpTls {
    HttpTls {
        roots: HttpTrustRoots::WebPki,
        spki_sha256: vec![],
    }
}

impl HttpRoute {
    pub fn validate(&self) -> crate::GatewayResult<Self> {
        let mut route = self.clone();
        let request = route.request(Bytes::new(), &HeaderMap::new())?;
        if request.parsed_url()?.scheme() == "https" && route.tls.is_none() {
            route.tls = Some(public_tls());
        }
        if let Some(models) = &route.models {
            let mut unique = std::collections::BTreeSet::new();
            if models.is_empty()
                || models.len() > 128
                || models
                    .iter()
                    .any(|model| model.is_empty() || model.len() > 256 || !unique.insert(model))
            {
                return Err(crate::GatewayConfigError::ModelNames.into());
            }
        }
        if !route.path.starts_with('/') || route.path.contains(['?', '#', '{', '}']) {
            return Err(crate::GatewayConfigError::RoutePath.into());
        }
        if !(route
            .headers
            .iter()
            .all(|(name, _)| !credential_header(name)))
        {
            return Err(crate::GatewayConfigError::CredentialHeader.into());
        }
        route.request(Bytes::new(), &HeaderMap::new())?.validate()?;
        Ok(route)
    }

    pub(crate) fn request(
        &self,
        body: Bytes,
        incoming: &HeaderMap,
    ) -> crate::GatewayResult<HttpFetchRequest> {
        let mut headers = self.headers.clone();
        // Connection values are ASCII by contract; a non-UTF-8 value still
        // names its tokens, so parse lossily rather than silently keeping
        // every header it named.
        let values: Vec<String> = incoming
            .get_all("connection")
            .iter()
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .collect();
        let connection = connection_headers(
            std::iter::repeat("connection").zip(values.iter().map(String::as_str)),
        );
        for (name, value) in incoming {
            let name = name.as_str();
            if !wire::FORBIDDEN_REQUEST.contains(name, value.to_str().unwrap_or(""))
                && !connection.iter().any(|token| token == name)
                && !credential_header(name)
                && !self
                    .headers
                    .iter()
                    .any(|(configured, _)| configured == name)
            {
                let value = value.to_str()?;
                // An incidental client header is dropped; one that would change
                // what the vendor does, outside the operation, is refused. The
                // body's encoding travels with it to preparation.
                if let Some(operation) = &self.operation
                    && name != "content-encoding"
                    && !operation
                        .forward(name, value)
                        .map_err(|error| crate::routing::RoutingError(error.to_string()))?
                {
                    continue;
                }
                headers.push((name.into(), value.into()));
            }
        }
        Ok(HttpFetchRequest {
            url: self.url.clone(),
            method: self.method.clone(),
            headers,
            body_base64: STANDARD.encode(body),
            tls: self.tls.clone(),
            max_response_bytes: self.max_response_bytes,
        })
    }

    /// The request this route signs: the client's request at `query`, then,
    /// on a signed operation, completed by that operation's preparation,
    /// which owns the final representation.
    pub(crate) fn prepared(
        &self,
        body: Bytes,
        incoming: &HeaderMap,
        query: Option<&str>,
    ) -> crate::GatewayResult<HttpFetchRequest> {
        let mut request = self.request(body, incoming)?;
        if let Some(query) = query {
            request
                .url
                .push(if request.url.contains('?') { '&' } else { '?' });
            request.url.push_str(query);
        }
        if let Some(operation) = &self.operation {
            let resource = hellas_fetch::HttpResource {
                origin: request.parsed_url()?.origin().ascii_serialization(),
                tls: self.tls.clone(),
                operations: vec![operation.clone()],
            };
            resource
                .prepare(&mut request)
                .map_err(|error| crate::routing::RoutingError(error.to_string()))?;
        }
        Ok(request)
    }
}
