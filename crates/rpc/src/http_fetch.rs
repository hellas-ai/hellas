//! RPC envelope sizing for signed HTTP exchanges, and the response a verified
//! Fetch output carries. The exchange vocabulary lives in `hellas_fetch::http`.

use hellas_fetch::http::{
    HttpFetchRequest, HttpRequestError, HttpResponseEvent, MAX_HTTP_RESPONSE_BYTES,
    check_attested_headers, decode_base64,
};

/// Admission for the advertised raw response ceiling. Its event count is the
/// largest that fits both the Fetch payload limit and the invocation spool.
/// Fragmentation is independently bounded; streaming never buffers to EOF.
pub fn response_bounds()
-> Result<(crate::protocol::invocation::fetch::FetchLimits, u64), HttpRequestError> {
    use crate::fetch::{MAX_FETCH_OUTPUT_EVENTS, MAX_FETCH_OUTPUT_PAYLOAD_BYTES};
    use crate::protocol::invocation::{
        MAX_INVOCATION_BYTES, fetch::FetchLimits, output::fetch_bounds,
    };
    let terminal =
        crate::fetch::encode_http_terminal(crate::output::HttpFraming::ChunkedTerminator)
            .map_err(|_| HttpRequestError("response bounds codec"))?;
    let bound = |events: u64| {
        let bytes = crate::protocol::invocation::fetch::http_event_bytes(
            MAX_HTTP_RESPONSE_BYTES,
            events as u32,
        );
        let bounds = fetch_bounds(bytes, events - 1, &terminal)
            .map_err(|_| HttpRequestError("response bounds codec"))?;
        Ok::<_, HttpRequestError>((bytes, bounds))
    };
    let (mut low, mut high) = (2, MAX_FETCH_OUTPUT_EVENTS as u64);
    while low < high {
        let candidate = low + (high - low).div_ceil(2);
        let (bytes, bounds) = bound(candidate)?;
        if bytes + terminal.len() as u64 <= MAX_FETCH_OUTPUT_PAYLOAD_BYTES as u64
            && bounds.spool <= MAX_INVOCATION_BYTES as u64
        {
            low = candidate;
        } else {
            high = candidate - 1;
        }
    }
    let (bytes, bounds) = bound(low)?;
    Ok((
        FetchLimits {
            max_request_body_bytes: hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES as u32,
            max_output_events: low as u32,
            max_spool_bytes: bounds.spool,
            max_encoded_result_frame: bounds.frame as u32,
            max_encoded_prepared_input: MAX_INVOCATION_BYTES as u32,
        },
        bytes + terminal.len() as u64,
    ))
}

/// A complete, structurally checked response reconstructed from authenticated
/// Fetch output. Callers verify signatures and the expected producer first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpFetchResponse {
    pub framing: hellas_fetch::http::HttpFraming,
    pub dropped_non_ascii: bool,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpFetchResponse {
    pub fn from_output(
        request: &HttpFetchRequest,
        output: &crate::fetch::FetchOutput,
    ) -> Result<Self, HttpRequestError> {
        // Standalone decoding has no funding policy. Admission checks the operation’s allowlist.
        request.validate()?;
        Self::decode(request, output, None, &[])
    }

    pub(crate) fn decode(
        request: &HttpFetchRequest,
        output: &crate::fetch::FetchOutput,
        allowed: Option<&[String]>,
        private: &[String],
    ) -> Result<Self, HttpRequestError> {
        use crate::output::{AdaptorEvent, OutputEvent};
        let (events, terminal) = output.output_event_payloads();
        let Ok(crate::fetch::FetchTerminalPayload::Http { framing }) =
            crate::fetch::decode_fetch_terminal_payload(terminal)
        else {
            return Err(HttpRequestError("missing HTTP body end mode"));
        };
        let mut response = None;
        for payload in events {
            let event = crate::fetch::decode_fetch_event_payload(payload)
                .map_err(|_| HttpRequestError("response event codec"))?;
            match event {
                OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Head {
                    dropped_non_ascii,
                    status,
                    headers,
                })) if response.is_none() => {
                    // Only a final status can answer the job: an interim 1xx
                    // is a hop artifact, not a completed paid response.
                    if !(200..=599).contains(&status) {
                        return Err(HttpRequestError("response status"));
                    }
                    check_attested_headers(&request.method, status, &headers, allowed, private)?;
                    if !framing.can_complete(&request.method, status) {
                        return Err(HttpRequestError("invalid HTTP body end mode"));
                    }
                    response = Some(Self {
                        framing,
                        dropped_non_ascii,
                        status,
                        headers,
                        body: Vec::new(),
                    });
                }
                OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Body { base64 })) => {
                    let response = response
                        .as_mut()
                        .ok_or(HttpRequestError("response body before head"))?;
                    let bytes = decode_base64(&base64)?;
                    if hellas_fetch::http::wire::null_body(&request.method, response.status)
                        || bytes.is_empty()
                        || response.body.len().saturating_add(bytes.len())
                            > request.max_response_bytes as usize
                    {
                        return Err(HttpRequestError("response body size"));
                    }
                    response.body.extend_from_slice(&bytes);
                }
                _ => return Err(HttpRequestError("unexpected or duplicate response event")),
            }
        }
        let response = response.ok_or(HttpRequestError("missing response head"))?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch::encode_fetch_event_payload;
    use crate::output::{AdaptorEvent, OutputEvent};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use hellas_auth::ProducerSigningKey;
    use hellas_fetch::{HttpTls, HttpTrustRoots};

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

    fn output(events: Vec<HttpResponseEvent>) -> crate::fetch::FetchOutput {
        let key = ProducerSigningKey::from_secret_bytes([1; 32]).unwrap();
        crate::fetch::FetchOutput::from_authenticated_payloads(
            key.public_key(),
            events
                .into_iter()
                .map(|event| {
                    encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(event)))
                        .unwrap()
                })
                .collect(),
            crate::fetch::encode_http_terminal(crate::output::HttpFraming::Length).unwrap(),
        )
    }
    fn head() -> HttpResponseEvent {
        HttpResponseEvent::Head {
            dropped_non_ascii: false,
            status: 200,
            headers: vec![],
        }
    }
    fn body(bytes: &[u8]) -> HttpResponseEvent {
        HttpResponseEvent::Body {
            base64: STANDARD.encode(bytes),
        }
    }
    #[test]
    fn bodyless_responses_ignore_content_length_and_reject_body_events() {
        for (method, status) in [("HEAD", 200), ("GET", 204), ("GET", 205), ("GET", 304)] {
            let mut request = request();
            request.method = method.into();
            let head = HttpResponseEvent::Head {
                dropped_non_ascii: false,
                status,
                headers: vec![("content-length".into(), "123".into())],
            };
            let result = HttpFetchResponse::from_output(&request, &output(vec![head.clone()]));
            assert_eq!(result.is_ok(), method == "HEAD" || status == 304);
            assert!(
                HttpFetchResponse::from_output(&request, &output(vec![head, body(b"x")])).is_err()
            );
        }
    }

    #[test]
    fn buyers_require_a_single_decimal_representation_length() {
        for (method, status) in [("HEAD", 200), ("GET", 304)] {
            let mut request = request();
            request.method = method.into();
            for values in [
                vec!["-1"],
                vec!["1, 2"],
                vec!["1", "1"],
                vec![""],
                vec!["+1"],
            ] {
                let head = HttpResponseEvent::Head {
                    dropped_non_ascii: false,
                    status,
                    headers: values
                        .into_iter()
                        .map(|v| ("content-length".into(), v.into()))
                        .collect(),
                };
                assert!(HttpFetchResponse::from_output(&request, &output(vec![head])).is_err());
            }
        }
    }

    #[test]
    fn even_signed_http_responses_must_obey_structure_and_request_limit() {
        let good = output(vec![head(), body(&[0, 255, 3])]);
        assert_eq!(
            HttpFetchResponse::from_output(&request(), &good)
                .unwrap()
                .body,
            vec![0, 255, 3]
        );
        for events in [
            vec![],
            vec![body(b"a"), head()],
            vec![head(), head()],
            vec![head(), body(b"abcd")],
            vec![
                head(),
                HttpResponseEvent::Body {
                    base64: "!!".into(),
                },
            ],
        ] {
            assert!(HttpFetchResponse::from_output(&request(), &output(events)).is_err());
        }
    }
}
