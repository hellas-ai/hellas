//! Caller-signed HTTP request vocabulary. Credential selection and secret values
//! stay with the provider.

pub mod path;

use crate::HttpTls;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

/// Maximum UTF-8 JSON bytes in the signed Fetch `request.body` event.
///
/// This is checked before callers allocate/sign a transcript and again after
/// verifiers authenticate it, so every Fetch implementation shares the same
/// v0.0.1 admission bound. It fits a coding agent's request near a 272k-token
/// context (history, encrypted reasoning and tool output); each resource signs
/// its own lower limit. Every other request-size bound derives from it.
pub const MAX_FETCH_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;

pub const MAX_HTTP_RESPONSE_BYTES: u32 = 8 * 1024 * 1024;
pub const MAX_HTTP_HEADERS_BYTES: usize = 16 * 1024;
pub const MAX_HTTP_HEADERS: usize = 64;
/// The largest raw HTTP body a signed request can carry: base64 inside the
/// request's JSON, with room for its URL, headers and TLS terms.
pub const MAX_HTTP_REQUEST_BODY_BYTES: usize = (MAX_FETCH_REQUEST_BODY_BYTES - 64 * 1024) / 4 * 3;

/// Headers reserved for provider-owned credentials.
pub const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "openai-organization",
    "openai-project",
    "chatgpt-account-id",
    "anthropic-organization-id",
];
pub fn credential_header(name: &str) -> bool {
    CREDENTIAL_HEADERS
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header))
}

pub fn hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Default allowlist materialised on an HTTP resource operation.
pub const PUBLIC_RESPONSE_HEADERS: &[&str] = &[
    "content-type",
    "content-encoding",
    "content-length",
    "retry-after",
];

pub fn attested_header(
    name: &str,
    allowed: Option<&[String]>,
    private: &[String],
    connection: &[&str],
) -> bool {
    allowed.is_none_or(|names| names.iter().any(|n| n == name))
        && public_header(name, private, connection)
}

/// Whether a response field may be attested. Connection options are taken
/// from the original head, before its Connection fields are removed.
pub fn public_header(name: &str, private: &[String], connection: &[&str]) -> bool {
    (name == "content-length" || !crate::resource::reserved_header(name))
        && !matches!(name, "set-cookie" | "set-cookie2")
        && !credential_header(name)
        && !private.iter().any(|header| header == name)
        && !connection
            .iter()
            .any(|option| name.eq_ignore_ascii_case(option.trim()))
}

pub fn check_attested_headers(
    headers: &[(String, String)],
    allowed: Option<&[String]>,
    private: &[String],
) -> Result<(), HttpRequestError> {
    check_headers(headers, false)?;
    if headers
        .iter()
        .any(|(name, _)| !attested_header(name, allowed, private, &[]))
    {
        return Err(HttpRequestError("unapproved Fetch response header"));
    }
    Ok(())
}

pub fn check_signed_headers(
    headers: &[(String, String)],
    private: &[String],
) -> Result<(), HttpRequestError> {
    check_headers(headers, false)?;
    if headers
        .iter()
        .any(|(name, _)| !public_header(name, private, &[]))
    {
        return Err(HttpRequestError(
            "private or connection-specific response header",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpFetchRequest {
    pub url: String,
    pub method: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<HttpTls>,
    pub max_response_bytes: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid HTTP Fetch request: {0}")]
pub struct HttpRequestError(pub &'static str);

impl HttpFetchRequest {
    pub fn decode(bytes: &[u8]) -> Result<Self, HttpRequestError> {
        if bytes.len() > MAX_FETCH_REQUEST_BODY_BYTES {
            return Err(HttpRequestError("request exceeds byte limit"));
        }
        let request: Self =
            serde_json::from_slice(bytes).map_err(|_| HttpRequestError("request schema"))?;
        request.validate()?;
        Ok(request)
    }

    pub fn validate(&self) -> Result<(), HttpRequestError> {
        let url = self.parsed_url()?;
        if (url.scheme() == "https") != self.tls.is_some() {
            return Err(HttpRequestError("`tls` must be present exactly for HTTPS"));
        }
        if url.scheme() == "http" && self.headers.iter().any(|(name, _)| credential_header(name)) {
            return Err(HttpRequestError("credentials require HTTPS"));
        }
        if !matches!(
            self.method.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
        ) {
            return Err(HttpRequestError("HTTP method"));
        }
        check_headers(&self.headers, true)?;
        if self.max_response_bytes == 0 || self.max_response_bytes > MAX_HTTP_RESPONSE_BYTES {
            return Err(HttpRequestError("response byte limit"));
        }
        self.body()?;
        if let Some(tls) = &self.tls {
            tls.validate()?;
        }
        Ok(())
    }

    pub fn parsed_url(&self) -> Result<url::Url, HttpRequestError> {
        if self.url.len() > 8192 {
            return Err(HttpRequestError("URL length"));
        }
        let url = url::Url::parse(&self.url).map_err(|_| HttpRequestError("URL"))?;
        if !matches!(url.scheme(), "https" | "http")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(HttpRequestError(
                "URL must be HTTP or HTTPS without userinfo or fragment",
            ));
        }
        Ok(url)
    }

    pub fn body(&self) -> Result<Vec<u8>, HttpRequestError> {
        if self.body_base64.len() > MAX_FETCH_REQUEST_BODY_BYTES {
            return Err(HttpRequestError("body length"));
        }
        decode_base64(&self.body_base64)
    }
}

pub fn decode_pin(pin: &str) -> Result<[u8; 32], HttpRequestError> {
    if pin.len() != 64 {
        return Err(HttpRequestError("SPKI pin must be 64 lowercase hex digits"));
    }
    let mut out = [0; 32];
    for (slot, &[hi, lo]) in out.iter_mut().zip(pin.as_bytes().as_chunks::<2>().0) {
        let digit = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(HttpRequestError("SPKI pin encoding")),
        };
        *slot = digit(hi)? * 16 + digit(lo)?;
    }
    Ok(out)
}

pub fn decode_base64(encoded: &str) -> Result<Vec<u8>, HttpRequestError> {
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| HttpRequestError("base64 encoding"))?;
    if STANDARD.encode(&bytes) != encoded {
        return Err(HttpRequestError("noncanonical base64"));
    }
    Ok(bytes)
}

pub fn check_headers(headers: &[(String, String)], request: bool) -> Result<(), HttpRequestError> {
    if headers.len() > MAX_HTTP_HEADERS
        || headers
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .sum::<usize>()
            > MAX_HTTP_HEADERS_BYTES
    {
        return Err(HttpRequestError("header limit"));
    }
    for (name, value) in headers {
        if name.is_empty()
            || !name.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == 0x60
                    || b"!#$%&'*+-.^_|~".contains(&b)
            })
            || !value
                .bytes()
                .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
        {
            return Err(HttpRequestError("header encoding"));
        }
        if request
            && matches!(
                name.as_str(),
                "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "keep-alive"
                    | "upgrade"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "te"
                    | "trailer"
            )
        {
            return Err(HttpRequestError("reserved request header"));
        }
    }
    Ok(())
}

/// One event of a signed HTTP response: its head, then its body in pieces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpResponseEvent {
    Head {
        status: u16,
        headers: Vec<(String, String)>,
    },
    /// Standard padded base64, preserving arbitrary binary bodies.
    Body { base64: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HttpTrustRoots;

    fn request() -> HttpFetchRequest {
        HttpFetchRequest {
            url: "https://example.com/v1/messages".into(),
            method: "POST".into(),
            headers: vec![],
            body_base64: "e30=".into(),
            tls: Some(HttpTls {
                roots: HttpTrustRoots::WebPki,
                spki_sha256: vec![],
            }),
            max_response_bytes: 3,
        }
    }
    #[test]
    fn transport_is_explicit_and_https_bytes_are_unchanged() {
        let mut request = request();
        let golden = br#"{"url":"https://example.com/v1/messages","method":"POST","headers":[],"body_base64":"e30=","tls":{"roots":{"mode":"web_pki"},"spki_sha256":[]},"max_response_bytes":3}"#;
        assert_eq!(serde_json::to_vec(&request).unwrap(), golden);
        assert_eq!(HttpFetchRequest::decode(golden).unwrap(), request);
        request.url = "http://example.com/v1/messages".into();
        assert_eq!(
            request.validate().unwrap_err().0,
            "`tls` must be present exactly for HTTPS"
        );
        request.tls = None;
        let bytes = serde_json::to_vec(&request).unwrap();
        assert!(!std::str::from_utf8(&bytes).unwrap().contains("\"tls\""));
        assert_eq!(HttpFetchRequest::decode(&bytes).unwrap(), request);
        request
            .headers
            .push(("authorization".into(), "secret".into()));
        assert_eq!(
            request.validate().unwrap_err().0,
            "credentials require HTTPS"
        );
        request.headers.clear();
        request.url = "https://example.com/v1/messages".into();
        assert_eq!(
            request.validate().unwrap_err().0,
            "`tls` must be present exactly for HTTPS"
        );
    }

    #[test]
    fn requests_reject_ambiguous_or_unbounded_transport_inputs() {
        for url in [
            "http://example.com/",
            "https://user:secret@example.com/",
            "https://example.com/#fragment",
        ] {
            let mut input = request();
            input.url = url.into();
            assert!(input.validate().is_err());
        }
        for name in [
            "host",
            "content-length",
            "transfer-encoding",
            "proxy-authorization",
        ] {
            let mut input = request();
            input.headers = vec![(name.into(), "x".into())];
            assert!(input.validate().is_err());
        }
        let mut input = request();
        input.headers = vec![("authorization".into(), "x\r\ny".into())];
        assert!(input.validate().is_err());
        input = request();
        input.max_response_bytes = MAX_HTTP_RESPONSE_BYTES + 1;
        assert!(input.validate().is_err());
        input = request();
        input.body_base64 = "e30".into();
        assert!(input.validate().is_err());
    }
}
