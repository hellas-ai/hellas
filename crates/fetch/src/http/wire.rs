//! HTTP/1 wire semantics shared by the Fetch sender, projector and verifier.
use serde::{Deserialize, Serialize};

pub struct ForbiddenRequest(pub(crate) &'static [&'static str]);
pub struct HopByHop(pub(crate) &'static [&'static str]);

/// Forbidden request fields in [Fetch §2.2.2](https://fetch.spec.whatwg.org/#forbidden-request-header).
/// The caller owns Accept-Encoding and Cookie is governed by the credential policy.
/// Membership includes prefixes, forwarding fields and method overrides.
pub const FORBIDDEN_REQUEST: ForbiddenRequest = ForbiddenRequest(&[
    "accept-charset",
    "access-control-request-headers",
    "access-control-request-method",
    "connection",
    "content-length",
    "cookie2",
    "date",
    "dnt",
    "expect",
    "host",
    "keep-alive",
    "origin",
    "referer",
    "set-cookie",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "via",
]);

/// Connection and the fields listed in [RFC 9110 §7.6.1](https://www.rfc-editor.org/rfc/rfc9110#section-7.6.1).
/// Connection options extend this set per hop.
pub const HOP_BY_HOP: HopByHop = HopByHop(&[
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "transfer-encoding",
    "upgrade",
]);

/// [RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112#section-6.3).
pub const FRAMING: &[&str] = &["content-length", "transfer-encoding"];

/// [Fetch §2.2.3](https://fetch.spec.whatwg.org/#null-body-status).
/// HEAD is bodyless independently of status under RFC 9112 §6.3.
pub const NULL_BODY: &[u16] = &[101, 103, 204, 205, 304];

pub fn null_body(method: &str, status: u16) -> bool {
    method == "HEAD" || NULL_BODY.contains(&status)
}

pub fn forwarding(name: &str) -> bool {
    matches!(
        name,
        "forwarded" | "via" | "x-real-ip" | "traceparent" | "tracestate"
    ) || name.starts_with("x-forwarded-")
        || name.starts_with("x-hellas-")
}

fn forbidden_method(value: &str) -> bool {
    // Fetch §2.2.2 keeps quoted strings, including embedded commas, in one member.
    let mut quoted = false;
    let mut escaped = false;
    value
        .split(|ch| {
            if escaped {
                escaped = false;
            } else if quoted && ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                quoted = !quoted;
            }
            ch == ',' && !quoted
        })
        .any(|member| {
            ["CONNECT", "TRACE", "TRACK"]
                .iter()
                .any(|m| member.trim_matches([' ', '\t']).eq_ignore_ascii_case(m))
        })
}

impl ForbiddenRequest {
    pub fn contains(&self, name: &str, value: &str) -> bool {
        self.0.contains(&name)
            || name.starts_with("proxy-")
            || name.starts_with("sec-")
            || forwarding(name)
            || (matches!(
                name,
                "x-http-method" | "x-http-method-override" | "x-method-override"
            ) && forbidden_method(value))
    }
}

impl HopByHop {
    pub fn contains(&self, name: &str, connection: &[&str]) -> bool {
        self.0.contains(&name)
            || connection
                .iter()
                .any(|opt| opt.trim().eq_ignore_ascii_case(name))
    }
}

/// RFC 9110 §8.6 permits a representation length on HEAD and 304.
pub fn signed_field(method: &str, status: u16, name: &str) -> bool {
    !FRAMING.contains(&name) || (name == "content-length" && (method == "HEAD" || status == 304))
}

const INVALID_LENGTH: super::HttpRequestError =
    super::HttpRequestError("invalid representation Content-Length");

pub(super) fn decimal_length(digits: &str) -> Result<&str, super::HttpRequestError> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(INVALID_LENGTH);
    }
    // Compare decimal values without imposing a machine integer limit.
    let significant = digits.trim_start_matches('0');
    Ok(if significant.is_empty() {
        "0"
    } else {
        significant
    })
}

/// RFC 9110 §8.6 allows equal decimal lengths to be combined into one field.
pub fn representation_length<'a>(
    values: impl Iterator<Item = &'a [u8]>,
) -> Result<Option<&'a str>, super::HttpRequestError> {
    let mut length = None;
    for field in values {
        let field = std::str::from_utf8(field).map_err(|_| INVALID_LENGTH)?;
        for member in field.split(',') {
            let value = decimal_length(member.trim_matches([' ', '\t']))?;
            if length.is_some_and(|previous| previous != value) {
                return Err(INVALID_LENGTH);
            }
            length = Some(value);
        }
    }
    Ok(length)
}

/// How the HTTP/1 client can recognize the end of a body (RFC 9112 §§6.3, 8, 9.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpFraming {
    Length,
    ChunkedTerminator,
    Close,
}

impl HttpFraming {
    /// RFC 9112 §6.3 orders bodyless responses, transfer coding, length and close.
    pub fn from_http1(
        method: &str,
        status: u16,
        last_transfer_encoding: Option<&str>,
        has_length: bool,
    ) -> Self {
        if head_ends_message(method, status) {
            return Self::Length;
        }
        if let Some(codings) = last_transfer_encoding {
            return if codings
                .rsplit(',')
                .next()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("chunked"))
            {
                Self::ChunkedTerminator
            } else {
                Self::Close
            };
        }
        if has_length {
            Self::Length
        } else {
            Self::Close
        }
    }

    pub fn can_complete(self, method: &str, status: u16) -> bool {
        !head_ends_message(method, status) || self == Self::Length
    }
}

// RFC 9112 §6.3 ends these messages at the head. A 205 has an empty, framed body.
fn head_ends_message(method: &str, status: u16) -> bool {
    method == "HEAD" || (100..200).contains(&status) || matches!(status, 204 | 304)
}

/// A successful signature attests the framing boundary the sender reached. A signed
/// invocation failure attests a cut and retains any verified head and body prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpBodyEnd {
    Complete(HttpFraming),
    Cut,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_sets_match_fetch_and_http1() {
        // Fetch §2.2.2, with D1's Accept-Encoding and the separate Cookie policy.
        let whatwg = "accept-charset accept-encoding access-control-request-headers access-control-request-method connection content-length cookie cookie2 date dnt expect host keep-alive origin referer set-cookie te trailer transfer-encoding upgrade via";
        assert_eq!(
            FORBIDDEN_REQUEST.0,
            whatwg
                .split_ascii_whitespace()
                .filter(|n| !matches!(*n, "accept-encoding" | "cookie"))
                .collect::<Vec<_>>()
        );
        for name in [
            "proxy-test",
            "sec-fetch-mode",
            "forwarded",
            "via",
            "x-forwarded-for",
            "x-real-ip",
            "traceparent",
            "tracestate",
            "x-hellas-id",
        ] {
            assert!(FORBIDDEN_REQUEST.contains(name, ""), "{name}");
        }
        for name in [
            "x-http-method",
            "x-http-method-override",
            "x-method-override",
        ] {
            for value in ["CONNECT", "get, track", "tRaCe"] {
                assert!(FORBIDDEN_REQUEST.contains(name, value));
            }
            for value in ["PATCH", "\"a,TRACE,b\"", "TRACKED"] {
                assert!(!FORBIDDEN_REQUEST.contains(name, value));
            }
        }
        for name in [
            "accept",
            "accept-encoding",
            "cookie",
            "date-range",
            "proxy",
            "section",
        ] {
            assert!(!FORBIDDEN_REQUEST.contains(name, "GET"));
        }

        // RFC 9110 §7.6.1 names Connection itself, then lists these five fields.
        let rfc = [
            "Connection",
            "Proxy-Connection",
            "Keep-Alive",
            "TE",
            "Transfer-Encoding",
            "Upgrade",
        ];
        assert_eq!(HOP_BY_HOP.0, rfc.map(str::to_ascii_lowercase));
        assert!(HOP_BY_HOP.contains("etag", &["ETag"]));
        assert!(!HOP_BY_HOP.contains("etag", &[]));
        assert_eq!(FRAMING, ["content-length", "transfer-encoding"]);
        assert_eq!(NULL_BODY, [101, 103, 204, 205, 304]);
        for status in 100..=599 {
            assert!(null_body("HEAD", status));
            assert_eq!(
                null_body("GET", status),
                matches!(status, 101 | 103 | 204 | 205 | 304)
            );
            assert_eq!(signed_field("GET", status, "content-length"), status == 304);
            assert!(signed_field("HEAD", status, "content-length"));
            assert!(!signed_field("HEAD", status, "transfer-encoding"));
        }
    }
}
