//! One service and method bound to one HTTP transport, and the bounded
//! projection of its response into signed event payloads.
use crate::ExecutorError;
use crate::http_transport::{
    CheckedHttpRequest, FetchProviderError, FetchProviderResponse, FetchProviderStream,
    HttpTransport,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{StreamExt, stream::Peekable};
use hellas_channel::work::Admitted;
use hellas_fetch::http::{
    HttpFetchRequest, HttpFraming, HttpResponseEvent, check_attested_headers, wire,
};
use hellas_rpc::{
    ContentId, FetchContract, InputEventEnvelope,
    fetch::{
        FetchTarget, MAX_FETCH_OUTPUT_EVENTS, encode_fetch_event_payload, encode_http_terminal,
        verify_input_events,
    },
    output::{AdaptorEvent, OutputEvent},
    protocol::{
        invocation::{
            InvocationPolicy,
            fetch::{CredentialSelection, FetchAdmission, FetchRoutePolicy},
            output::OutputBudget,
        },
        value::{CanonicalDecodeError, decode_canonical_dag_cbor},
    },
};
use std::{pin::Pin, sync::Arc};

/// The Fetch an executor serves: the service, method and manifest a caller
/// signs, pinned to the transport that answers them.
#[derive(Clone)]
pub struct BoundHttpRoute {
    service: String,
    method: String,
    environment: ContentId,
    transport: Arc<dyn HttpTransport>,
}

impl BoundHttpRoute {
    pub fn new(
        service: impl Into<String>,
        method: impl Into<String>,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<Self, CanonicalDecodeError> {
        Ok(Self {
            service: service.into(),
            method: method.into(),
            environment: FetchContract::http()?.manifest_id(),
            transport,
        })
    }

    pub(crate) fn serves(&self, service: &str, method: &str) -> bool {
        self.service == service && self.method == method
    }

    /// Bind a signed invocation, under the admission that accepted it, to this
    /// route's transport. Every credential and response header rule comes from
    /// the signed policy, and nothing is sent until the response is pulled.
    pub(crate) fn admit(&self, job: &Admitted) -> Result<AdmittedFetch, ExecutorError> {
        let prepared = job.invocation();
        let invalid = |reason: &str| ExecutorError::InvalidInput(reason.into());
        let (facts, selection) = job
            .facts()
            .and_then(|facts| Some((facts, facts.fetch()?)))
            .ok_or_else(|| invalid("missing accepted Fetch selection"))?;
        let policy =
            InvocationPolicy::from_canonical_bytes(prepared.application_policy.as_bytes())?;
        let (admission, credentials) = selection.dispatch(&policy)?;
        let [artifact] = prepared.input.artifacts.as_slice() else {
            return Err(invalid("missing Fetch request"));
        };
        let events: Vec<InputEventEnvelope> = decode_canonical_dag_cbor(artifact.bytes.as_bytes())?;
        let input = verify_input_events(&events)?;
        if !self.serves(&input.service, &input.method) {
            return Err(invalid("Fetch route unavailable"));
        }
        if let FetchRoutePolicy::SealedRoute { service, method } = &admission.route
            && (input.service != *service || input.method != *method)
        {
            return Err(invalid("Fetch signed route is not admitted"));
        }
        let environment = input.execution_environment;
        if environment != self.environment
            || environment != prepared.request.execution_environment
            || environment != admission.contract.manifest_id()
        {
            return Err(invalid("Fetch route manifest mismatch"));
        }
        let selected = credentials
            .as_ref()
            .map_or(FetchTarget::Generic, |selected| FetchTarget::Resource {
                resource: selected.resource,
                operation: selected.operation,
            });
        if selected != input.target {
            return Err(invalid("Fetch credentials differ from the signed target"));
        }
        let http = HttpFetchRequest::decode(input.body.as_bytes())?;
        // The head and the terminal take one event each.
        let pieces = (admission.limits.max_output_events as usize)
            .min(MAX_FETCH_OUTPUT_EVENTS)
            .saturating_sub(2);
        Ok(AdmittedFetch {
            response: Projection {
                transport: self.transport.clone(),
                method: http.method.clone(),
                body_limit: http.max_response_bytes as usize,
                pieces,
                unhurried: pieces.div_ceil(2),
                credentials: credentials.clone(),
                stage: Stage::Request(Box::new(CheckedHttpRequest {
                    http,
                    credentials,
                    input_commitment: input.input_commitment,
                })),
            },
            admission: admission.clone(),
            budget: job.admission().output_budget(facts)?,
            max_output_bytes: facts.limits.max_output_bytes,
        })
    }
}

/// A signed Fetch bound to one route's transport, and what admitted it.
pub(crate) struct AdmittedFetch {
    pub(crate) response: Projection,
    pub(crate) admission: FetchAdmission,
    pub(crate) budget: OutputBudget,
    pub(crate) max_output_bytes: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Projected {
    Event(Vec<u8>),
    Terminal(Vec<u8>),
}

/// The response's signed payloads: its head, its body as it arrives, then one
/// terminal. Pulling one applies backpressure to the transport without a
/// second queue; dropping this, or a pull in progress, drops the exchange.
pub(crate) struct Projection {
    transport: Arc<dyn HttpTransport>,
    method: String,
    body_limit: usize,
    /// Body events the signed limit still allows.
    pieces: usize,
    /// Until this few are left, body bytes leave as they arrive.
    unhurried: usize,
    credentials: Option<CredentialSelection>,
    stage: Stage,
}

enum Stage {
    Request(Box<CheckedHttpRequest>),
    Body {
        status: u16,
        framing: HttpFraming,
        stream: Peekable<FetchProviderStream>,
    },
    Ended,
}

impl Projection {
    /// The only response headers a sealed operation may sign.
    pub(crate) fn response_headers(&self) -> Option<&[String]> {
        self.credentials
            .as_ref()
            .map(|selected| selected.response_headers.as_slice())
    }

    /// The next payload. The caller stops at a terminal or an error.
    pub(crate) async fn next(&mut self) -> Result<Projected, FetchProviderError> {
        let failed = |reason: &str| FetchProviderError::failed(reason);
        Ok(match std::mem::replace(&mut self.stage, Stage::Ended) {
            Stage::Request(request) => {
                let FetchProviderResponse { head, stream } = self.transport.run(*request).await?;
                if !(200..=599).contains(&head.status) {
                    return Err(failed("invalid HTTP status"));
                }
                let private = self.credentials.as_ref().map(|c| c.private.as_slice());
                check_attested_headers(
                    &self.method,
                    head.status,
                    &head.headers,
                    self.response_headers(),
                    private.unwrap_or_default(),
                )
                .map_err(|e| failed(&format!("invalid HTTP response headers: {e}")))?;
                self.stage = Stage::Body {
                    status: head.status,
                    framing: head.framing,
                    stream: stream.peekable(),
                };
                event(HttpResponseEvent::Head {
                    dropped_non_ascii: head.dropped_non_ascii,
                    status: head.status,
                    headers: head.headers,
                })?
            }
            Stage::Body {
                status,
                framing,
                mut stream,
            } => match stream.next().await.transpose()? {
                Some(mut bytes) => {
                    // Once half the events are gone, each carries its share
                    // of the bytes still allowed: however finely the upstream
                    // writes, the answer never runs out of events first. An
                    // error stays in the stream for the next pull.
                    if (1..=self.unhurried).contains(&self.pieces) {
                        let share = self.body_limit.div_ceil(self.pieces);
                        while bytes.len() < share
                            && let Some(Ok(more)) =
                                Pin::new(&mut stream).next_if(Result::is_ok).await
                        {
                            bytes.extend(more);
                        }
                    }
                    if bytes.is_empty() || wire::null_body(&self.method, status) {
                        return Err(failed("unexpected HTTP body"));
                    }
                    self.body_limit =
                        self.body_limit.checked_sub(bytes.len()).ok_or_else(|| {
                            FetchProviderError::caller_limit(
                                "HTTP response exceeds signed byte limit",
                            )
                        })?;
                    self.pieces = self.pieces.saturating_sub(1);
                    self.stage = Stage::Body {
                        status,
                        framing,
                        stream,
                    };
                    event(HttpResponseEvent::Body {
                        base64: STANDARD.encode(bytes),
                    })?
                }
                None if framing.can_complete(&self.method, status) => {
                    Projected::Terminal(encode_http_terminal(framing)?)
                }
                None => return Err(failed("invalid HTTP body end mode")),
            },
            Stage::Ended => return Err(failed("HTTP response already ended")),
        })
    }
}

fn event(event: HttpResponseEvent) -> Result<Projected, FetchProviderError> {
    let event = OutputEvent::Adaptor(AdaptorEvent::Http(event));
    Ok(Projected::Event(encode_fetch_event_payload(&event)?))
}

#[cfg(test)]
mod tests;
