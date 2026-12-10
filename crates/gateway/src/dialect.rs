//! Text presentations over sellers that speak a vendor protocol. The gateway
//! encodes each request in the protocol of the seller it tries, sends it as
//! authenticated HTTP, and decodes the signed vendor bytes for the client.
use super::backend::provenance::completed_provenance;
use super::{WorkEvent, route::RouteExecution};
use crate::http_fetch::observation::{Metrics, Observation};
use crate::http_fetch::{First, open};
use crate::{HttpTarget, RoutingError, routing::Selection};
use axum::{
    Router,
    http::{HeaderMap, HeaderValue},
};
use futures::StreamExt;
use hellas_adaptors::{
    BackendError, BackendEvent, BackendFuture, BackendRequest, BackendStream, ExecutionBackend,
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
    let state = DialectState {
        targets,
        execution,
        metrics: Metrics::new(),
    };
    Ok(crate::state::text_router(
        Arc::new(state),
        |state, selection, client| DialectBackend {
            state,
            selection,
            client,
        },
    ))
}

struct DialectBackend {
    state: Arc<DialectState>,
    selection: Selection,
    client: Option<Dialect>,
}

impl ExecutionBackend for DialectBackend {
    fn stream<'a>(&'a self, request: BackendRequest) -> BackendFuture<'a, BackendStream> {
        Box::pin(async move {
            crate::backend::stateless(request.raw.value())?;
            // Each candidate seller gets the request in the format of the
            // operation it chose; one that cannot express it is refused
            // before anything is sent.
            let mut encoded = BTreeMap::new();
            for (id, target) in &self.state.targets {
                let format = target.format(self.client).expect("validated route");
                let canonical = &request.execution.canonical;
                encoded.insert(
                    id.clone(),
                    format.seller.clone().encode(canonical, self.client),
                );
            }
            let mut selection = self.selection.clone();
            // Observed as the same vendor HTTP an untranslated route serves.
            let first = self.state.targets.values().next().expect("validated route");
            let mut observed =
                Observation::new(&self.state.metrics, &first.route.path, selection.job.jobs());
            observed.model(selection.model.as_deref());
            let (accepted, status, headers, first, events) =
                open(&self.state.execution, &mut selection, |id| {
                    let format = self.state.targets[id]
                        .format(self.client)
                        .expect("validated route");
                    let rejected = |error: String| crate::WorkGatewayError::Rejected(error.into());
                    let body = match &encoded[id] {
                        Ok(encoded) => serde_json::to_vec(&encoded.body)
                            .map_err(|error| rejected(error.to_string()))?,
                        Err(error) => return Err(rejected(error.to_string())),
                    };
                    let mut headers = HeaderMap::new();
                    headers.insert("content-type", HeaderValue::from_static("application/json"));
                    // The decoders read the vendor's bytes as sent.
                    headers.insert("accept-encoding", HeaderValue::from_static("identity"));
                    let upstream = format
                        .route
                        .request(body.into(), &headers)
                        .map_err(|error| rejected(error.to_string()))?;
                    self.state.targets[id].work(&upstream)
                })
                .await?;
            let id = selection.backend.clone().unwrap_or_default();
            let limit = self.state.targets[&id]
                .format(self.client)
                .expect("validated route")
                .route
                .max_response_bytes as usize;
            observed.backend(&id, selection.affinity);
            let headers = crate::http_fetch::response_headers(headers);
            let header = |name| headers.get(name).and_then(|value| value.to_str().ok());
            observed.status(status);
            observed.content(header("content-type"), header("content-encoding"));
            selection.observe(status, &headers);
            if header("content-encoding").is_some_and(|value| value != "identity") {
                return Err(BackendError::failed("the seller's response is encoded"));
            }
            let First::Chunk(first) = first else {
                return Err(BackendError::failed("the seller's response has no body"));
            };
            if !(200..300).contains(&status) {
                return Err(refusal(status, first, events, limit).await);
            }
            let decoder = encoded
                .remove(&id)
                .expect("selected target")
                .map_err(|_| BackendError::failed("the accepting seller was not sent a request"))?;
            let initial = accepted
                .as_ref()
                .map(crate::backend::provenance::provenance_from_execution);
            Ok(BackendStream::new(
                decode(first, events, decoder.decoder(), accepted, limit, observed),
                initial,
            ))
        })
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
