//! Text presentations over sellers that speak a vendor protocol. The gateway
//! encodes each request in the protocol of the seller it tries, sends it as
//! authenticated HTTP, and decodes the signed vendor bytes for the client.
use super::backend::provenance::completed_provenance;
use super::{WorkEvent, route::RouteExecution};
use crate::http_fetch::observation::{Metrics, Observation};
use crate::http_fetch::{First, Opened, event_stream, mark_dropped_fields, open};
use crate::{HttpTarget, RoutingError, routing::Selection};
use axum::{
    Router,
    http::{HeaderMap, HeaderValue},
};
use futures::StreamExt;
use hellas_adaptors::{
    BackendError, BackendEvent, BackendStream, RawRequest, WireAdaptor,
    seller::{Decoder, Dialect},
};
use hellas_fetch::http::HttpResponseEvent;
use hellas_rpc::output::{AdaptorEvent, OutputEvent, StopReason};
use std::{collections::BTreeMap, sync::Arc};

struct DialectState {
    targets: BTreeMap<String, HttpTarget>,
    execution: Arc<RouteExecution>,
    metrics: Metrics,
}

pub(super) fn router(
    mut targets: BTreeMap<String, HttpTarget>,
    execution: Arc<RouteExecution>,
) -> crate::GatewayResult<Router> {
    for target in targets.values_mut() {
        if target.formats.is_empty() {
            return Err(
                RoutingError("every target of a translated route needs a protocol".into()).into(),
            );
        }
        target.route = target.route.validate()?;
        for format in &mut target.formats {
            format.route = format.route.validate()?;
        }
    }
    use hellas_adaptors::{
        anthropic::AnthropicMessagesAdaptor,
        openai::{
            chat_completions::OpenAiChatCompletionsAdaptor, completions::OpenAiCompletionsAdaptor,
            responses::OpenAiResponsesAdaptor,
        },
    };
    let paths = crate::state::PATHS;
    Ok(Router::new()
        .route(
            paths[0],
            endpoint(
                OpenAiChatCompletionsAdaptor,
                Some(Dialect::OpenaiChat),
                "chatcmpl",
            ),
        )
        .route(
            paths[1],
            endpoint(
                OpenAiResponsesAdaptor,
                Some(Dialect::OpenaiResponses),
                "resp",
            ),
        )
        .route(
            paths[2],
            endpoint(
                AnthropicMessagesAdaptor,
                Some(Dialect::AnthropicMessages),
                "msg",
            ),
        )
        .route(paths[3], endpoint(OpenAiCompletionsAdaptor, None, "cmpl"))
        .with_state(Arc::new(DialectState {
            targets,
            execution,
            metrics: Metrics::new(),
        })))
}

struct Candidate<'a> {
    route: &'a crate::HttpRoute,
    encoded: Option<hellas_adaptors::seller::Encoded>,
    dialect: Dialect,
}

/// The most candidate reasons a refusal reports.
const MAX_REASONS: usize = 4;

/// How far a candidate operation got before it refused the request.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Model,
    Query,
    Headers,
    Encoding,
    Preparation,
}

/// The first signed operation that accepts the request, trying the client's
/// own format first. When none does, the refusal lists the candidates'
/// reasons, closest first: one at the request's own path, then the one that
/// got furthest.
fn candidate<'a>(
    target: &'a HttpTarget,
    client: Option<Dialect>,
    raw: &RawRequest,
    canonical: &hellas_adaptors::CanonicalExecution,
    headers: &HeaderMap,
    path: &str,
    query: Option<&str>,
) -> Result<(crate::WorkFetchRequest, Candidate<'a>), String> {
    let mut refused = Vec::new();
    let own = |f: &&crate::Format| Some(f.seller.dialect) == client;
    for format in target
        .formats
        .iter()
        .filter(own)
        .chain(target.formats.iter().filter(|f| !own(f)))
    {
        let route = &format.route;
        let prepare = || -> Result<(crate::WorkFetchRequest, Candidate<'a>), (Stage, String)> {
            if let Some(models) = &route.models
                && !models
                    .iter()
                    .any(|m| raw.value().get("model").and_then(|v| v.as_str()) == Some(m))
            {
                return Err((Stage::Model, "model outside the offered operation".into()));
            }
            let same = Some(format.seller.dialect) == client;
            // A query is the client protocol's, like Claude Code's
            // `?beta=true` on Messages: it reaches only a seller of that
            // protocol, and a translated request goes without it.
            let query = query.filter(|_| same);
            if let Some(op) = &route.operation
                && !match query {
                    None => op.queries.is_empty(),
                    Some(q) => op.queries.iter().any(|allowed| allowed == q),
                }
            {
                return Err((Stage::Query, "query outside the offered operation".into()));
            }
            let mut headers = headers.clone();
            if same {
                for name in ["openai-beta", "anthropic-beta", "anthropic-version"] {
                    if headers.contains_key(name)
                        && route
                            .operation
                            .as_ref()
                            .is_some_and(|op| !op.headers.iter().any(|rule| rule.name == name))
                    {
                        return Err((
                            Stage::Headers,
                            format!("unsupported semantic header {name}"),
                        ));
                    }
                }
            } else {
                if headers.contains_key("openai-beta") {
                    return Err((
                        Stage::Headers,
                        "cannot translate a vendor beta header".into(),
                    ));
                }
                // Ingress checked the client's version against its own
                // protocol; the destination's comes from its operation.
                headers.remove("anthropic-version");
                // Like the query, a Messages client's beta tokens (Claude
                // Code's `claude-code-20250219,...`) are its protocol's: the
                // codec has already refused any body field the destination
                // cannot express, so the tokens have nothing left to govern.
                headers.remove("anthropic-beta");
            }
            let encoding = |e: String| (Stage::Encoding, e);
            let encoded = if same && !format.seller.requires_rewrite(canonical) {
                // A stream is decoded even for a client of its own protocol.
                if raw.value()["stream"] == true {
                    hellas_adaptors::seller::refuse_choices(canonical)
                        .map_err(|e| encoding(e.to_string()))?;
                }
                None
            } else {
                if client == Some(Dialect::AnthropicMessages)
                    && hellas_adaptors::anthropic::clears_history(raw, canonical)
                {
                    return Err(encoding(
                        "cannot translate a request to clear thinking history".into(),
                    ));
                }
                Some(
                    format
                        .seller
                        .clone()
                        .encode(canonical, client)
                        .map_err(|e| encoding(e.to_string()))?,
                )
            };
            // Messages requires a cap. One the client left out is the
            // operation's own, which the preparation of a Messages profile
            // fills in: another's goes in its own protocol's field. Without
            // either there is no number to send that the vendor surely takes.
            let capped = route
                .operation
                .as_ref()
                .and_then(|op| op.profile.as_ref()?.dialect())
                == Some(Dialect::AnthropicMessages);
            if encoded.is_some()
                && format.seller.dialect == Dialect::AnthropicMessages
                && canonical.sampling.max_output_tokens.is_none()
                && !capped
            {
                return Err(encoding(
                    "this seller's protocol needs an output token limit".into(),
                ));
            }
            let body = match &encoded {
                None => raw.bytes().to_vec(),
                Some(e) => serde_json::to_vec(&e.body).map_err(|e| encoding(e.to_string()))?,
            };
            headers.remove("content-encoding");
            headers.insert("content-type", HeaderValue::from_static("application/json"));
            headers.insert("accept-encoding", HeaderValue::from_static("identity"));
            let preparation = |e: String| (Stage::Preparation, e);
            let upstream = route
                .prepared(body.into(), &headers, query)
                .map_err(|e| preparation(e.to_string()))?;
            Ok((
                target
                    .work(&upstream)
                    .map_err(|e| preparation(e.to_string()))?,
                Candidate {
                    route,
                    encoded,
                    dialect: format.seller.dialect,
                },
            ))
        };
        match prepare() {
            Ok(request) => return Ok(request),
            Err((stage, reason)) => refused.push((route.path == path, stage, route, reason)),
        }
    }
    // A stable sort keeps the order tried among equally close candidates.
    refused.sort_by_key(|(same_path, stage, ..)| std::cmp::Reverse((*same_path, *stage)));
    Err(match refused.as_slice() {
        [] => "no operation accepts this request".into(),
        [(.., reason)] => reason.clone(),
        refused => {
            let mut reasons = refused
                .iter()
                .take(MAX_REASONS)
                .map(|(.., route, reason)| {
                    let queries = route
                        .operation
                        .as_ref()
                        .filter(|op| !op.queries.is_empty())
                        .map(|op| format!("?{}", op.queries.join("|")))
                        .unwrap_or_default();
                    format!("{}{queries}: {reason}", route.path)
                })
                .collect::<Vec<_>>()
                .join("; ");
            if let Some(more) = refused.len().checked_sub(MAX_REASONS).filter(|n| *n > 0) {
                reasons += &format!("; {more} more");
            }
            reasons
        }
    })
}

fn endpoint<A>(
    adaptor: A,
    client: Option<Dialect>,
    surface: &'static str,
) -> axum::routing::MethodRouter<Arc<DialectState>>
where
    A: WireAdaptor + Copy + Send + Sync + 'static,
    A::ParsedRequest: Send + 'static,
    A::StreamState: Send + 'static,
{
    axum::routing::post(
        move |axum::extract::State(state): axum::extract::State<Arc<DialectState>>,
              axum::Extension(mut selection): axum::Extension<Selection>,
              uri: axum::http::Uri,
              headers: HeaderMap,
              body: axum::body::Bytes| async move {
            let raw = match crate::affinity::decoded_body(&headers, &body)
                .map_err(str::to_owned)
                .and_then(|b| RawRequest::from_slice(&b).map_err(|e| e.to_string()))
            {
                Ok(raw) => raw,
                Err(e) => {
                    return crate::dispatch::backend_error(
                        &adaptor,
                        surface,
                        BackendError::rejected(e),
                    );
                }
            };
            if let Err(e) = source_version(client, &headers) {
                return crate::dispatch::backend_error(
                    &adaptor,
                    surface,
                    BackendError::rejected(e),
                );
            }
            let stream = raw.value().get("stream").and_then(|v| v.as_bool()) == Some(true);
            if let Err(e) = crate::backend::stateless(raw.value()) {
                return crate::dispatch::backend_error(&adaptor, surface, e);
            }
            let parsed = match adaptor.parse(raw.clone()) {
                Ok(parsed) => parsed,
                Err(e) => return crate::dispatch::adaptor_error(&adaptor, surface, e),
            };
            let execution = match adaptor.to_execution_request(&parsed) {
                Ok(request) => request,
                Err(e) => return crate::dispatch::adaptor_error(&adaptor, surface, e),
            };
            let mut selected_candidate = None;
            let mut observed = Observation::new(&state.metrics, uri.path(), selection.job.jobs());
            observed.model(selection.model.as_deref());
            let opened = match open(&state.execution, &mut selection, stream, |id| {
                let target = state
                    .targets
                    .get(id)
                    .ok_or(crate::WorkGatewayError::Unsupported)?;
                let (work, selected) = candidate(
                    target,
                    client,
                    &raw,
                    &execution.canonical,
                    &headers,
                    uri.path(),
                    uri.query(),
                )
                // Another backend may offer an operation that accepts it.
                .map_err(|e| {
                    let refused = crate::WorkGatewayError::Rejected(e.into());
                    crate::WorkGatewayError::PreProposal(Box::new(refused))
                })?;
                selected_candidate = Some(selected);
                Ok(work)
            })
            .await
            {
                Ok(opened) => opened,
                Err(e) => return crate::dispatch::backend_error(&adaptor, surface, e.into()),
            };
            let id = selection.backend.as_deref().unwrap_or_default();
            let Some(candidate) = selected_candidate else {
                return crate::dispatch::backend_error(
                    &adaptor,
                    surface,
                    BackendError::failed("selected operation unavailable"),
                );
            };
            let is_vendor_stream = event_stream(&opened.headers);
            if candidate.encoded.is_none()
                && (!is_vendor_stream || !(200..300).contains(&opened.status))
            {
                // A JSON body is only usable whole.
                let opened = if is_vendor_stream {
                    opened
                } else {
                    let limit = candidate.route.max_response_bytes as usize;
                    match crate::http_fetch::buffered(opened, limit).await {
                        Ok(opened) => opened,
                        Err(e) => {
                            return crate::dispatch::backend_error(&adaptor, surface, e.into());
                        }
                    }
                };
                return crate::http_fetch::relay(
                    opened,
                    &selection,
                    candidate.route,
                    &axum::http::Method::POST,
                    observed,
                );
            };
            let Opened {
                accepted,
                status,
                headers,
                dropped_non_ascii,
                first,
                events,
            } = opened;
            let limit = candidate.route.max_response_bytes as usize;
            observed.backend(id, selection.affinity);
            let headers = crate::http_fetch::response_headers(headers);
            let header = |name| headers.get(name).and_then(|v| v.to_str().ok());
            observed.status(status);
            observed.content(header("content-type"), header("content-encoding"));

            let marked = |mut response: axum::response::Response| {
                mark_dropped_fields(response.headers_mut(), dropped_non_ascii);
                response
            };
            let rejected = |e| marked(crate::dispatch::backend_error(&adaptor, surface, e));
            if header("content-encoding").is_some_and(|v| v != "identity") {
                return rejected(BackendError::failed("encoded seller response"));
            }
            // An event stream committed at its head has no body yet.
            let (first, early) = match first {
                First::Chunk(first) => (Some(first), false),
                First::Pending => (None, true),
                First::End(_) if !(200..300).contains(&status) => {
                    return rejected(refused(status, None));
                }
                First::End(_) => {
                    return rejected(BackendError::failed("seller response has no body"));
                }
            };
            if !(200..300).contains(&status) {
                // The vendor's words, from the evidence the outcome classifier
                // reads under the operation's profile.
                let errors = candidate
                    .route
                    .operation
                    .as_ref()
                    .and_then(|op| op.profile.as_ref())
                    .map_or(candidate.dialect, |profile| profile.error_dialect());
                let first = first.unwrap_or_default();
                let refusal = refusal(status, first, events, limit, errors, is_vendor_stream);
                return rejected(refusal.await);
            }
            let initial = accepted
                .as_ref()
                .map(crate::backend::provenance::provenance_from_execution);
            let stream_out = BackendStream::new(
                decode(
                    first,
                    events,
                    candidate
                        .encoded
                        .map_or_else(|| Decoder::for_dialect(candidate.dialect), |e| e.decoder()),
                    accepted,
                    limit,
                    observed,
                ),
                initial,
            );
            let context = crate::dispatch::render_context(surface, selection.job.now());
            marked(
                crate::dispatch::render(
                    adaptor, parsed, stream_out, stream, early, context, surface,
                )
                .await,
            )
        },
    )
}

/// The client's API version, checked once against its own protocol: only a
/// Messages client names one, and only the version the Messages profile pins.
fn source_version(client: Option<Dialect>, headers: &HeaderMap) -> Result<(), &'static str> {
    let mut versions = headers.get_all("anthropic-version").iter();
    match (versions.next(), versions.next()) {
        (None, _) => Ok(()),
        (Some(version), None)
            if client == Some(Dialect::AnthropicMessages)
                && version.as_bytes() == hellas_fetch::profile::ANTHROPIC_VERSION.as_bytes() =>
        {
            Ok(())
        }
        _ => Err("unsupported anthropic-version"),
    }
}

/// The next of a seller's response after its head.
enum Next {
    Body(Vec<u8>),
    Transcript(Vec<u8>),
    /// The verified end.
    End,
}

/// Reads on, or tells why the response cannot be trusted to be whole.
async fn next(events: &mut crate::WorkFetchStream) -> Result<Next, BackendError> {
    loop {
        return match events.next().await.transpose()? {
            Some(WorkEvent::Accepted(_)) => continue,
            Some(WorkEvent::Transcript(transcript)) => Ok(Next::Transcript(transcript)),
            Some(WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
                HttpResponseEvent::Body { base64 },
            )))) => hellas_fetch::http::decode_base64(&base64)
                .map(Next::Body)
                .map_err(|_| BackendError::failed("invalid HTTP response encoding")),
            Some(WorkEvent::Output(OutputEvent::Finished {
                stop_reason: StopReason::EndOfText,
                usage: None,
            })) => Ok(Next::End),
            Some(WorkEvent::Output(_)) => Err(BackendError::failed("unexpected HTTP Fetch event")),
            None => Err(BackendError::failed(
                "HTTP Fetch ended without verified completion",
            )),
        };
    }
}

/// A vendor's refusal or failure, with the vendor's message as the outcome
/// classifier finds it in a body of `errors`' shapes. A body that fails to
/// arrive is that failure: neither a timeout nor a body over `limit`, whose
/// end is never seen, is the vendor's refusal.
async fn refusal(
    status: u16,
    mut body: Vec<u8>,
    mut events: crate::WorkFetchStream,
    limit: usize,
    errors: Dialect,
    sse: bool,
) -> BackendError {
    loop {
        if body.len() > limit {
            return BackendError::failed("HTTP response exceeds Fetch limit");
        }
        match next(&mut events).await {
            Ok(Next::Body(bytes)) => body.extend(bytes),
            Ok(Next::Transcript(_)) => {}
            Ok(Next::End) => break,
            Err(error) => return error,
        }
    }
    refused(
        status,
        hellas_fetch::usage::refusal_message(errors, sse, &body),
    )
}

/// The vendor's status decides what a client may do next, with or without
/// words of its own.
fn refused(status: u16, message: Option<String>) -> BackendError {
    let message = format!(
        "seller refused: {}",
        message.as_deref().unwrap_or("no reason given")
    );
    match status {
        429 => BackendError::Busy(message),
        400..=499 => BackendError::Rejected(message),
        _ => BackendError::Unavailable(message),
    }
}

fn decode(
    first: Option<Vec<u8>>,
    mut events: crate::WorkFetchStream,
    mut decoder: Decoder,
    accepted: Option<hellas_rpc::provenance::ExecutionProvenance>,
    limit: usize,
    mut observed: Observation,
) -> impl futures::Stream<Item = Result<BackendEvent, BackendError>> + Send + 'static {
    let failed = |error: hellas_adaptors::AdaptorError| BackendError::failed(error.to_string());
    async_stream::try_stream! {
        let mut size = 0usize;
        let mut body = first;
        loop {
            let bytes = match body.take() {
                Some(bytes) => bytes,
                None => match next(&mut events).await? {
                    Next::Body(bytes) => bytes,
                    Next::End => {
                        observed.complete();
                        for event in decoder.finish().map_err(failed)? {
                            yield BackendEvent::Output(event);
                        }
                        decoder.failure().map_or(Ok(()), Err).map_err(failed)?;
                        return;
                    }
                    Next::Transcript(transcript) => {
                        yield BackendEvent::Provenance(completed_provenance(
                            accepted.as_ref(),
                            &transcript,
                        ));
                        continue;
                    }
                },
            };
            size = size.saturating_add(bytes.len());
            if size > limit {
                Err(BackendError::failed("HTTP response exceeds Fetch limit"))?;
            }
            observed.chunk(&bytes);
            for event in decoder.push(&bytes).map_err(failed)? {
                yield BackendEvent::Output(event);
            }
            decoder.failure().map_or(Ok(()), Err).map_err(failed)?;
        }
    }
}

#[cfg(test)]
mod tests;
