//! Text presentations over sellers that speak a vendor protocol. The gateway
//! encodes each request in the protocol of the seller it tries, sends it as
//! authenticated HTTP, and decodes the signed vendor bytes for the client.
use super::backend::provenance::completed_provenance;
use super::{WorkEvent, route::RouteExecution};
use crate::http_fetch::observation::{Metrics, Observation};
use crate::http_fetch::{First, Opened, mark_dropped_fields, open};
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

fn candidate<'a>(
    target: &'a HttpTarget,
    client: Option<Dialect>,
    raw: &RawRequest,
    canonical: &hellas_adaptors::CanonicalExecution,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<(crate::WorkFetchRequest, Candidate<'a>), String> {
    let mut last = "no operation accepts this request".to_string();
    let own = |f: &&crate::Format| Some(f.seller.dialect) == client;
    for format in target
        .formats
        .iter()
        .filter(own)
        .chain(target.formats.iter().filter(|f| !own(f)))
    {
        let route = &format.route;
        let prepare = || -> Result<(crate::WorkFetchRequest, Candidate<'a>), String> {
            if let Some(models) = &route.models
                && !models
                    .iter()
                    .any(|m| raw.value().get("model").and_then(|v| v.as_str()) == Some(m))
            {
                return Err("model outside the offered operation".into());
            }
            if let Some(op) = &route.operation
                && !match query {
                    None => op.queries.is_empty(),
                    Some(q) => op.queries.iter().any(|allowed| allowed == q),
                }
            {
                return Err("query outside the offered operation".into());
            }
            let same = Some(format.seller.dialect) == client;
            let mut headers = headers.clone();
            if same {
                for name in ["openai-beta", "anthropic-beta", "anthropic-version"] {
                    if headers.contains_key(name)
                        && route
                            .operation
                            .as_ref()
                            .is_some_and(|op| !op.headers.iter().any(|rule| rule.name == name))
                    {
                        return Err(format!("unsupported semantic header {name}"));
                    }
                }
            } else {
                if ["anthropic-beta", "openai-beta"]
                    .iter()
                    .any(|n| headers.contains_key(*n))
                {
                    return Err("cannot translate a vendor beta header".into());
                }
                // Ingress checked the client's version against its own
                // protocol; the destination's comes from its operation.
                headers.remove("anthropic-version");
            }
            let encoded = if same && !format.seller.requires_rewrite(canonical) {
                None
            } else {
                Some(
                    format
                        .seller
                        .clone()
                        .encode(canonical, client)
                        .map_err(|e| e.to_string())?,
                )
            };
            let body = match &encoded {
                None => raw.bytes().to_vec(),
                Some(e) => serde_json::to_vec(&e.body).map_err(|e| e.to_string())?,
            };
            headers.remove("content-encoding");
            headers.insert("content-type", HeaderValue::from_static("application/json"));
            headers.insert("accept-encoding", HeaderValue::from_static("identity"));
            let mut upstream = route
                .request(body.into(), &headers)
                .map_err(|e| e.to_string())?;
            if let Some(q) = query {
                upstream.url.push('?');
                upstream.url.push_str(q);
            }
            if let Some(op) = &route.operation {
                let resource = hellas_fetch::HttpResource {
                    origin: upstream
                        .parsed_url()
                        .map_err(|e| e.to_string())?
                        .origin()
                        .ascii_serialization(),
                    tls: route.tls.clone(),
                    operations: vec![op.clone()],
                };
                resource.prepare(&mut upstream).map_err(|e| e.to_string())?;
            }
            Ok((
                target.work(&upstream).map_err(|e| e.to_string())?,
                Candidate {
                    route,
                    encoded,
                    dialect: format.seller.dialect,
                },
            ))
        };
        match prepare() {
            Ok(request) => return Ok(request),
            Err(reason) => last = reason,
        }
    }
    Err(last)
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
            let opened = match open(&state.execution, &mut selection, |id| {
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
                    uri.query(),
                )
                .map_err(|e| crate::WorkGatewayError::Rejected(e.into()))?;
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
            let is_vendor_stream = opened.headers.iter().any(|(name, value)| {
                name == "content-type"
                    && value
                        .split(';')
                        .next()
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("text/event-stream"))
            });
            if candidate.encoded.is_none()
                && (!is_vendor_stream || !(200..300).contains(&opened.status))
            {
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
            let First::Chunk(first) = first else {
                return rejected(BackendError::failed("seller response has no body"));
            };
            if !(200..300).contains(&status) {
                return rejected(refusal(status, first, events, limit).await);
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
                crate::dispatch::render(adaptor, parsed, stream_out, stream, context, surface)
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

/// A vendor's refusal or failure, with the vendor's message.
async fn refusal(
    status: u16,
    mut body: Vec<u8>,
    mut events: crate::WorkFetchStream,
    limit: usize,
) -> BackendError {
    while body.len() <= limit
        && let Some(Ok(WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
            HttpResponseEvent::Body { base64 },
        ))))) = events.next().await
    {
        body.extend(hellas_fetch::http::decode_base64(&base64).unwrap_or_default());
    }
    let message = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|body| Some(body.pointer("/error/message")?.as_str()?.to_owned()));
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
    first: Vec<u8>,
    mut events: crate::WorkFetchStream,
    mut decoder: Decoder,
    accepted: Option<hellas_rpc::provenance::ExecutionProvenance>,
    limit: usize,
    mut observed: Observation,
) -> impl futures::Stream<Item = Result<BackendEvent, BackendError>> + Send + 'static {
    let failed = |error: hellas_adaptors::AdaptorError| BackendError::failed(error.to_string());
    async_stream::try_stream! {
        let mut size = 0usize;
        let mut body = Some(first);
        loop {
            let bytes = match body.take() {
                Some(bytes) => bytes,
                None => match events.next().await.transpose().map_err(BackendError::from)? {
                    Some(WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
                        HttpResponseEvent::Body { base64 },
                    )))) => hellas_fetch::http::decode_base64(&base64)
                        .map_err(|_| BackendError::failed("invalid HTTP response encoding"))?,
                    Some(WorkEvent::Output(OutputEvent::Finished {
                        stop_reason: StopReason::EndOfText,
                        usage: None,
                    })) => {
                        observed.complete();
                        for event in decoder.finish().map_err(failed)? {
                            yield BackendEvent::Output(event);
                        }
                        return;
                    }
                    Some(WorkEvent::Transcript(transcript)) => {
                        yield BackendEvent::Provenance(completed_provenance(
                            accepted.as_ref(),
                            &transcript,
                        ));
                        continue;
                    }
                    Some(WorkEvent::Accepted(_)) => continue,
                    Some(WorkEvent::Output(_)) => {
                        Err(BackendError::failed("unexpected HTTP Fetch event"))?
                    }
                    None => Err(BackendError::failed(
                        "HTTP Fetch ended without verified completion",
                    ))?,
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
        }
    }
}

#[cfg(test)]
mod tests;
