//! HTTP bytes over authenticated Fetch, without translating vendor schemas.
//!
//! The provider's acceptance heads the response as `x-hellas-commitment-bin`
//! and `x-hellas-provider`; the signed transcript trails the body as
//! `x-hellas-transcript` (a header on a bodyless response). A transcript too
//! large to carry inline is not delivered to the HTTP caller: the trailer is
//! omitted and `x-hellas-transcript-digest` names the lowercase hex SHA-256 of
//! the canonical signed bytes, which the caller must obtain out of band. The
//! gateway neither retains nor serves that copy.
mod config;
pub(crate) mod observation;
use crate::routing;
pub use crate::routing::RoutingError;

pub use config::HttpRoute;
#[cfg(test)]
mod tests;

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use futures::StreamExt;
use hellas_fetch::http::{HttpResponseEvent, wire};
use hellas_rpc::output::{AdaptorEvent, OutputEvent, StopReason};
use hellas_rpc::provenance::{ExecutionProvenance, TRANSCRIPT_DIGEST_KEY, TRANSCRIPT_KEY};
use http_body::Frame;
use std::{collections::BTreeMap, sync::Arc};
use tracing::Instrument;

use super::{WorkEvent, WorkFetchRequest, json_error};
use crate::backend::provenance::transcript_header;
use hellas_adaptors::BackendError;

#[derive(Clone)]
pub(crate) struct BackendName(pub String);

fn attributed(mut response: Response, name: &str) -> Response {
    response.extensions_mut().insert(BackendName(name.into()));
    response
}

struct HttpState {
    targets: BTreeMap<String, crate::HttpTarget>,
    paid: Arc<crate::route::RouteExecution>,
    metrics: observation::Metrics,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum HttpOpenError {
    #[error("missing authenticated HTTP response head")]
    MissingHead,
    #[error("unexpected HTTP Fetch event before the response body")]
    UnexpectedEvent,
    #[error("HTTP Fetch ended without verified completion")]
    Ended,
    #[error(transparent)]
    Paid(#[from] super::WorkGatewayError),
    #[error(transparent)]
    Http(#[from] hellas_fetch::http::HttpRequestError),
}

impl From<HttpOpenError> for BackendError {
    fn from(failure: HttpOpenError) -> Self {
        match failure {
            HttpOpenError::Paid(error) => error.into(),
            failure => BackendError::Unavailable(chain(&failure)),
        }
    }
}

/// What the response status waits for after the head: the first body bytes,
/// the verified end of a body that has none (with its transcript, if any),
/// or nothing, for an event stream committed at its head.
pub(crate) enum First {
    Chunk(Vec<u8>),
    End(Option<Vec<u8>>),
    Pending,
}

pub(super) fn router(
    mut targets: BTreeMap<String, crate::HttpTarget>,
    paid: Arc<crate::route::RouteExecution>,
) -> crate::GatewayResult<Router> {
    for target in targets.values_mut() {
        target.route = target.route.validate()?;
    }
    let first = &targets
        .values()
        .next()
        .ok_or_else(|| RoutingError("HTTP route has no targets".into()))?
        .route;
    let path = first.path.clone();
    for target in targets.values() {
        if target.route.path != first.path
            || target.route.method != first.method
            || target.route.models != first.models
        {
            return Err(RoutingError("HTTP targets must have the same route key".into()).into());
        }
    }
    Ok(Router::new()
        .route(&path, axum::routing::any(handle))
        .with_state(Arc::new(HttpState {
            targets,
            paid,
            metrics: observation::Metrics::new(),
        })))
}

async fn handle(
    State(state): State<Arc<HttpState>>,
    axum::Extension(mut selected): axum::Extension<routing::Selection>,
    request: Request,
) -> Response {
    let mut observed =
        observation::Observation::new(&state.metrics, request.uri().path(), selected.job.jobs());
    let (parts, body) = request.into_parts();
    let body =
        match axum::body::to_bytes(body, hellas_fetch::http::MAX_HTTP_REQUEST_BODY_BYTES).await {
            Ok(body) => body,
            Err(_) => {
                observed.status(413);
                observed.complete();
                return json_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "HTTP request exceeds Fetch limit",
                );
            }
        };
    observed.model(selected.model.as_deref());
    // An untranslated route knows nothing of the protocol: a refusal before
    // the first body byte keeps its status rather than cutting a body.
    let result = open(&state.paid, &mut selected, false, |id| {
        let target = state
            .targets
            .get(id)
            .ok_or(super::WorkGatewayError::Unsupported)?;
        let upstream = target
            .route
            .prepared(body.clone(), &parts.headers, parts.uri.query())
            .map_err(|e| super::WorkGatewayError::Rejected(e.into()))?;
        target.work(&upstream)
    })
    .instrument(observed.span.clone())
    .await;
    let opened = match result {
        Ok(value) => value,
        Err(failure) => {
            let error = BackendError::from(failure);
            // A refusal says why; a failure's cause stays in the log.
            let message = match error {
                BackendError::Rejected(_)
                | BackendError::Denied(_)
                | BackendError::Quota(_)
                | BackendError::PaymentRequired(_)
                | BackendError::Busy(_)
                | BackendError::IncompatiblePeer
                | BackendError::Conflict(_)
                | BackendError::Cut(_) => error.to_string(),
                BackendError::Timeout(_) => "authenticated Fetch timed out".into(),
                BackendError::Unavailable(_)
                | BackendError::Failed(_)
                | BackendError::Output(_) => "authenticated Fetch failed".into(),
            };
            if matches!(
                error,
                BackendError::Timeout(_) | BackendError::Unavailable(_) | BackendError::Failed(_)
            ) {
                tracing::warn!(backend = ?selected.backend, %error, "HTTP Fetch failed");
            }
            let status = super::backend_status(&error);
            observed.status(status.as_u16());
            return attributed(
                super::payment_header(json_error(status, message), &error),
                selected.backend.as_deref().unwrap_or(""),
            );
        }
    };
    let backend = selected.backend.as_deref().unwrap_or("");
    let route = &state.targets[backend].route;
    relay(opened, &selected, route, &parts.method, observed)
}

pub(super) fn relay(
    opened: Opened,
    selected: &routing::Selection,
    route: &crate::HttpRoute,
    method: &axum::http::Method,
    mut observed: observation::Observation,
) -> Response {
    let Opened {
        accepted,
        status,
        headers,
        dropped_non_ascii,
        first,
        mut events,
    } = opened;
    let backend = selected.backend.as_deref().unwrap_or("");
    let max_response_bytes = route.max_response_bytes;
    observed.backend(backend, selected.affinity);
    observed.bind_response(selected.response_binding(&route.path));
    observed.status(status);
    let representation_length = if wire::signed_field(method.as_str(), status, "content-length") {
        headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .and_then(|(_, value)| HeaderValue::from_str(value).ok())
    } else {
        None
    };
    let mut headers = response_headers(headers);
    mark_dropped_fields(&mut headers, dropped_non_ascii);
    if let Some(length) = representation_length {
        headers.insert("content-length", length);
    }
    observed.content(
        headers
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        headers
            .get("content-encoding")
            .and_then(|value| value.to_str().ok()),
    );
    if wire::null_body(method.as_str(), status) {
        let First::End(transcript) = first else {
            observed.status(502);
            return json_error(StatusCode::BAD_GATEWAY, "invalid bodyless HTTP completion");
        };
        observed.complete();
        // Without a body there is nowhere to trail it; the head waited for it.
        if let Some(transcript) = transcript {
            let (name, value) = transcript_header(&transcript);
            headers.insert(name, value);
        }
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::from_u16(status).unwrap();
        *response.headers_mut() = std::mem::take(&mut headers);
        return provenanced(attributed(response, backend), accepted);
    }
    let mut size = 0usize;
    if let First::Chunk(bytes) = &first {
        size = bytes.len();
        if size > max_response_bytes as usize {
            observed.status(502);
            return json_error(StatusCode::BAD_GATEWAY, "HTTP response exceeds Fetch limit");
        }
    }
    let name = backend.to_owned();
    let stream = async_stream::try_stream! {
        let mut transcript = None;
        match first {
            First::Chunk(bytes) => {
                observed.chunk(&bytes);
                yield Frame::data(Bytes::from(bytes));
            }
            First::Pending => {}
            First::End(signed) => {
                observed.complete();
                if let Some(signed) = signed {
                    let (name, value) = transcript_header(&signed);
                    yield Frame::trailers(HeaderMap::from_iter([(name, value)]));
                }
                return;
            }
        }
        while let Some(event) = events.next().instrument(observed.span.clone()).await {
            let event = event.map_err(|failure| {
                tracing::warn!(backend = %name, error = %chain(&failure), "HTTP Fetch stream failed");
                std::io::Error::other("Fetch stream verification failed")
            })?;
            let event = match event {
                WorkEvent::Output(event) => event,
                WorkEvent::Transcript(signed) => {
                    transcript = Some(signed);
                    continue;
                }
                WorkEvent::Accepted(_) => continue,
            };
            match event {
                OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Body { base64 })) => {
                    let bytes = hellas_fetch::http::decode_base64(&base64)
                        .map_err(|_| std::io::Error::other("invalid HTTP response encoding"))?;
                    size = size.saturating_add(bytes.len());
                    if size > max_response_bytes as usize {
                        Err(std::io::Error::other("HTTP response exceeds Fetch limit"))?;
                    }
                    if bytes.is_empty() {
                        continue;
                    }
                    observed.chunk(&bytes);
                    yield Frame::data(Bytes::from(bytes));
                }
                OutputEvent::Finished { stop_reason: StopReason::EndOfText, usage: None } => {
                    observed.complete();
                    if let Some(transcript) = transcript.take() {
                        let (name, value) = transcript_header(&transcript);
                        yield Frame::trailers(HeaderMap::from_iter([(name, value)]));
                    }
                    return;
                }
                _ => Err(std::io::Error::other("unexpected HTTP Fetch event"))?,
            }
        }
        Err(std::io::Error::other("HTTP Fetch ended without verified completion"))?;
    };
    let stream: futures::stream::BoxStream<'static, Result<Frame<Bytes>, std::io::Error>> =
        Box::pin(stream);
    // Announce the trailer: HTTP/1.1 sends it to clients that accept
    // trailers (`TE: trailers`). Which of the two evidence fields arrives
    // depends on the transcript's size, which is not known yet.
    headers.insert(
        axum::http::header::TRAILER,
        HeaderValue::from_str(&format!("{TRANSCRIPT_KEY}, {TRANSCRIPT_DIGEST_KEY}"))
            .expect("header names are valid trailer tokens"),
    );
    let mut response = Response::new(Body::new(http_body_util::StreamBody::new(stream)));
    *response.status_mut() = StatusCode::from_u16(status).unwrap();
    *response.headers_mut() = headers;
    provenanced(attributed(response, backend), accepted)
}

/// The accepted job's identity, for the provenance layer to render as headers.
fn provenanced(mut response: Response, accepted: Option<ExecutionProvenance>) -> Response {
    if let Some(accepted) = accepted {
        response.extensions_mut().insert(accepted);
    }
    response
}

/// The provider's acceptance, if reported, the upstream response head and
/// what follows it up to the first body bytes.
pub(super) struct Opened {
    pub accepted: Option<ExecutionProvenance>,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub dropped_non_ascii: bool,
    pub first: First,
    pub events: super::WorkFetchStream,
}

pub(super) fn mark_dropped_fields(headers: &mut HeaderMap, dropped_non_ascii: bool) {
    if dropped_non_ascii {
        headers.insert(
            "x-hellas-dropped-non-ascii",
            HeaderValue::from_static("true"),
        );
    }
}

/// Reads a whole response before its status is sent, so a response the
/// caller's cap cuts, that exceeds `limit`, that cannot be read or that ends
/// before its verified completion is answered with that error, not a broken
/// body.
pub(crate) async fn buffered(
    mut opened: Opened,
    limit: usize,
) -> Result<Opened, super::WorkGatewayError> {
    let failed = |reason: &str| super::WorkGatewayError::Execution(reason.into());
    let mut events = Vec::new();
    let mut ended = matches!(opened.first, First::End(_));
    let mut size = match &opened.first {
        First::Chunk(bytes) => bytes.len(),
        First::End(_) | First::Pending => 0,
    };
    loop {
        if size > limit {
            return Err(failed("HTTP response exceeds Fetch limit"));
        }
        if ended {
            break;
        }
        let event = opened
            .events
            .next()
            .await
            .transpose()?
            .ok_or_else(|| failed("HTTP Fetch ended without verified completion"))?;
        ended = match &event {
            WorkEvent::Output(OutputEvent::Finished {
                stop_reason: StopReason::EndOfText,
                usage: None,
            }) => true,
            WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
                HttpResponseEvent::Body { base64 },
            ))) => {
                let bytes = hellas_fetch::http::decode_base64(base64)
                    .map_err(|_| failed("invalid HTTP response encoding"))?;
                size = size.saturating_add(bytes.len());
                false
            }
            WorkEvent::Transcript(_) | WorkEvent::Accepted(_) => false,
            WorkEvent::Output(_) => return Err(failed("unexpected HTTP Fetch event")),
        };
        events.push(Ok(event));
    }
    opened.events = Box::pin(futures::stream::iter(events));
    Ok(opened)
}

/// Whether `headers` head a server-sent event stream.
pub(crate) fn event_stream(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        name == "content-type"
            && value
                .split(';')
                .next()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("text/event-stream"))
    })
}

/// Opens the job and reads it until its status can be committed: a refusal
/// or failure that arrives before the first body byte is the response.
///
/// With `early`, a successful event stream is committed at its head instead:
/// a vendor may hold its first event for as long as it reads a long prompt,
/// and a client that waits that long for a status gives up. A failure after
/// that head ends the body rather than choosing the status.
pub(crate) async fn open(
    paid: &crate::route::RouteExecution,
    selection: &mut routing::Selection,
    early: bool,
    request: impl FnMut(&str) -> Result<WorkFetchRequest, super::WorkGatewayError>,
) -> Result<Opened, HttpOpenError> {
    let mut stream = paid.fetch(selection, request).await?;
    let accepted = super::accepted(&mut stream).await;
    let (status, headers, dropped_non_ascii) = match stream.next().await.transpose()? {
        Some(WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
            HttpResponseEvent::Head {
                status,
                headers,
                dropped_non_ascii,
            },
        )))) if (200..=599).contains(&status) => {
            hellas_fetch::http::check_headers(&headers, false)?;
            (status, headers, dropped_non_ascii)
        }
        _ => return Err(HttpOpenError::MissingHead),
    };
    if early
        && (200..300).contains(&status)
        && !wire::NULL_BODY.contains(&status)
        && event_stream(&headers)
    {
        return Ok(Opened {
            accepted,
            status,
            headers,
            dropped_non_ascii,
            first: First::Pending,
            events: stream,
        });
    }
    let mut transcript = None;
    let first = loop {
        match stream.next().await.transpose()? {
            Some(WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
                HttpResponseEvent::Body { base64 },
            )))) => {
                let bytes = hellas_fetch::http::decode_base64(&base64)?;
                if !bytes.is_empty() {
                    break First::Chunk(bytes);
                }
            }
            Some(WorkEvent::Transcript(signed)) => transcript = Some(signed),
            Some(WorkEvent::Output(OutputEvent::Finished {
                stop_reason: StopReason::EndOfText,
                usage: None,
            })) => break First::End(transcript),
            Some(_) => return Err(HttpOpenError::UnexpectedEvent),
            None => return Err(HttpOpenError::Ended),
        }
    };
    Ok(Opened {
        accepted,
        status,
        headers,
        dropped_non_ascii,
        first,
        events: stream,
    })
}

pub(crate) fn response_headers(headers: Vec<(String, String)>) -> HeaderMap {
    let mut result = HeaderMap::new();
    let connection = connection_headers(
        headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    );
    let options: Vec<_> = connection.iter().map(String::as_str).collect();
    for (name, value) in headers {
        if hellas_fetch::http::public_header(&name, &[], &options)
            && name != "content-length"
            && let (Ok(name), Ok(value)) = (
                name.parse::<axum::http::HeaderName>(),
                value.parse::<HeaderValue>(),
            )
        {
            result.append(name, value);
        }
    }
    result
}

fn connection_headers<'a>(headers: impl Iterator<Item = (&'a str, &'a str)>) -> Vec<String> {
    headers
        .filter(|(name, _)| *name == "connection")
        .flat_map(|(_, value)| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect()
}

/// Error messages and their causes, without repeating causes already quoted.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.ends_with(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}
