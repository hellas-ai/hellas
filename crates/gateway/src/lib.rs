pub mod jobs;
#[macro_use]
extern crate tracing;

mod access;
mod affinity;
mod route;
mod routing;
pub use access::GatewayAccess;
pub use route::{Format, HttpTarget, Presentation, Route};
pub use routing::RoutingState;
mod archive;
mod audio;
mod backend;
mod completion;
mod decision;
mod dispatch;
mod error;
pub mod router;
mod speech;
pub use error::{GatewayConfigError, GatewayError, GatewayResult};
pub use speech::SpeechTarget;
mod dialect;
mod http_fetch;
mod image;
mod listener;
mod pipeline;
mod provenance_layer;
mod state;

use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::Stream;
use hellas_adaptors::BackendError;
use serde::Serialize;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Semaphore;

pub use archive::ArchiveOptions;
pub use hellas_adaptors::PaymentRequired;
pub use hellas_rpc::compute_event::ComputeEvent;
pub use http_fetch::{HttpRoute, RoutingError};
pub use listener::{RequestTimeouts, serve_listener};

/// A Fetch run under the selected backend's policy.
#[derive(Clone)]
pub struct WorkFetchRequest {
    pub service: String,
    pub method: String,
    pub body: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum WorkGatewayError {
    #[error("{0}")]
    PreProposal(Box<WorkGatewayError>),
    #[error("request does not match its resource: {0}")]
    Rejected(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("grant access refused: {0}")]
    Denied(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("resource allowance exhausted: {0}")]
    Quota(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error(transparent)]
    PaymentRequired(#[from] PaymentRequired),
    #[error("Work backend does not support this application")]
    Unsupported,
    #[error("{}", BackendError::IncompatiblePeer)]
    IncompatiblePeer,
    #[error(transparent)]
    Busy(#[from] WorkGatewayBusy),
    #[error("provider is unreachable: {0}")]
    Unreachable(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("Work deadline passed: {0}")]
    Timeout(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("Work execution failed: {0}")]
    Execution(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// A paid response the caller's response cap cut short.
    #[error("response cut by your cap: the delivered prefix is the paid output")]
    Cut,
}

/// The one mapping from Work failures to what every presentation reports.
impl From<WorkGatewayError> for BackendError {
    fn from(error: WorkGatewayError) -> Self {
        let message = error.to_string();
        match error {
            WorkGatewayError::PreProposal(error) => Self::from(*error),
            WorkGatewayError::Rejected(_) | WorkGatewayError::Unsupported => {
                BackendError::Rejected(message)
            }
            WorkGatewayError::IncompatiblePeer => BackendError::IncompatiblePeer,
            WorkGatewayError::Denied(_) => BackendError::Denied(message),
            WorkGatewayError::Quota(_) => BackendError::Quota(message),
            WorkGatewayError::PaymentRequired(reason) => reason.into(),
            WorkGatewayError::Busy(_) => BackendError::Busy(message),
            WorkGatewayError::Timeout(_) => BackendError::Timeout(message),
            WorkGatewayError::Unreachable(_) | WorkGatewayError::Execution(_) => {
                BackendError::Unavailable(message)
            }
            WorkGatewayError::Cut => BackendError::Cut(message),
        }
    }
}

/// The HTTP status of a backend failure, on every presentation.
pub(crate) fn backend_status(error: &BackendError) -> StatusCode {
    match error {
        BackendError::Rejected(_) => StatusCode::BAD_REQUEST,
        BackendError::Denied(_) => StatusCode::FORBIDDEN,
        BackendError::Quota(_) => StatusCode::TOO_MANY_REQUESTS,
        BackendError::PaymentRequired(_) => StatusCode::PAYMENT_REQUIRED,
        BackendError::Busy(_) => StatusCode::SERVICE_UNAVAILABLE,
        BackendError::Conflict(_) => StatusCode::CONFLICT,
        BackendError::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
        BackendError::IncompatiblePeer | BackendError::Unavailable(_) => StatusCode::BAD_GATEWAY,
        BackendError::Failed(_) => StatusCode::INTERNAL_SERVER_ERROR,
        // A client does not retry a 4xx, and a retry would pay again.
        BackendError::Output(_) | BackendError::Cut(_) => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

/// One event of accepted work, as a source reports it to presentations.
#[derive(Clone, Debug)]
pub enum WorkEvent<E> {
    /// The provider accepted the job. Reported once, before any output.
    Accepted(hellas_rpc::provenance::ExecutionProvenance),
    /// Authenticated output: prefixes, then the terminal.
    Output(E),
    /// Canonical bytes of the provider-signed transcript, reported once the
    /// job has completed, just before its terminal output.
    Transcript(Vec<u8>),
}

pub type WorkOutputStream<E> =
    futures::stream::BoxStream<'static, Result<WorkEvent<E>, WorkGatewayError>>;
pub type WorkFetchStream = WorkOutputStream<hellas_rpc::output::OutputEvent>;

/// The acceptance at the head of `events`, if the source reports one; any
/// other first event stays at the head.
pub(crate) async fn accepted<E: Send + 'static>(
    events: &mut WorkOutputStream<E>,
) -> Option<hellas_rpc::provenance::ExecutionProvenance> {
    use futures::StreamExt as _;
    let first = events.next().await?;
    if let Ok(WorkEvent::Accepted(provenance)) = first {
        return Some(provenance);
    }
    let rest = std::mem::replace(events, Box::pin(futures::stream::empty()));
    *events = Box::pin(futures::stream::once(std::future::ready(first)).chain(rest));
    None
}

/// Work admission capacity is exhausted or the backend is shutting down.
#[derive(Debug, thiserror::Error)]
#[error("Work gateway is busy; retry later")]
pub struct WorkGatewayBusy;

#[derive(Clone, Debug, thiserror::Error)]
pub enum WorkShutdownError {
    #[error("gateway task state is poisoned")]
    Poisoned,
    #[error("gateway task failed: {0}")]
    Task(#[source] Arc<tokio::task::JoinError>),
    #[error("gateway retains unresolved work for recovery: {0}")]
    Recovery(#[source] Arc<dyn std::error::Error + Send + Sync>),
}

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct BackendInfo {
    pub id: String,
    pub instance: u64,
    pub evaluator: Option<String>,
    pub max_in_flight: usize,
    pub in_flight: usize,
    pub down: bool,
    pub error: Option<String>,
}

impl BackendInfo {
    pub fn evaluator_for<'a>(backends: &'a [Self], id: &str) -> Option<&'a str> {
        backends
            .iter()
            .find(|backend| backend.id == id)?
            .evaluator
            .as_deref()
    }
}

/// The source every presentation runs its jobs on.
pub trait WorkExecutionBackend: Send + Sync {
    fn backends(&self) -> Vec<BackendInfo>;
    /// The slots of one backend, granted in arrival order and closed once the
    /// backend is replaced.
    fn slots(&self, backend: &str) -> Arc<Semaphore>;
    /// The provider's acceptance, authenticated prefixes, the signed
    /// transcript, then durable completion. After proposal the backend owns
    /// collection and funding obligations across disconnects, unless it
    /// cancels the work with its provider.
    fn fetch(
        &self,
        backend: &str,
        request_job: Arc<jobs::Job>,
        request: WorkFetchRequest,
    ) -> Result<WorkFetchStream, WorkGatewayError>;

    /// Run a rendered Compute job: acceptance, authenticated artifact chunks,
    /// the signed transcript, then durable completion. The backend owns
    /// proposed work across requester disconnects.
    fn run(
        &self,
        backend: &str,
        request_job: Arc<jobs::Job>,
        job: hellas_client::model::ComputeJob,
    ) -> Result<WorkOutputStream<ComputeEvent>, WorkGatewayError>;

    /// The selected backend's Compute step bound, resolved before rendering.
    fn max_steps<'a>(
        &'a self,
        _backend: &'a str,
        _request_job: &'a jobs::Job,
    ) -> futures::future::BoxFuture<'a, Result<Option<u64>, WorkGatewayError>> {
        Box::pin(async { Ok(None) })
    }

    /// Finish accepted work and its funding obligations during graceful shutdown.
    fn drain(&self) -> futures::future::BoxFuture<'_, Result<(), WorkShutdownError>>;
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct ConnectionId {
    id: u64,
    alive: Arc<()>,
}

impl ConnectionId {
    fn next() -> Self {
        static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed),
            alive: Arc::new(()),
        }
    }
}

pub async fn listener_router(
    app: axum::Router,
    node: hellas_authority::node::NodeCoordinator,
    archive: ArchiveOptions,
    jobs: Arc<jobs::Jobs>,
    require_auth: bool,
) -> GatewayResult<axum::Router> {
    let policy = archive::Policy::new(archive, jobs);
    let app =
        app.layer(provenance_layer::ProvenanceLayer)
            .layer(axum::middleware::from_fn_with_state(
                policy,
                archive::record,
            ));
    #[cfg(feature = "otel")]
    let app = app.layer(axum::middleware::from_fn(
        hellas_rpc::telemetry::http::trace_request,
    ));
    Ok(app.layer(access::BearerLayer::new(node, require_auth)))
}

/// A refusal or failure in the OpenAI error shape.
fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    path_error("", status, message)
}

/// A request an adaptor rejected, in the OpenAI error shape.
fn request_error(error: hellas_adaptors::openai::RequestError) -> Response {
    let status = StatusCode::from_u16(error.status).expect("an adaptor status is valid");
    json_error(status, error.message)
}

/// A refusal or failure on `path`, in the error shape of the wire format
/// served there: Anthropic's on its Messages path, OpenAI's elsewhere.
fn path_error(path: &str, status: StatusCode, message: impl Into<String>) -> Response {
    log_error(status);
    let render = if path == state::ANTHROPIC_PATH {
        hellas_adaptors::anthropic::render_error
    } else {
        hellas_adaptors::openai::render_error
    };
    dispatch::wire_response(render(status.as_u16(), message.into()))
        .unwrap_or_else(|_| status.into_response())
}

/// Paths and error details can include caller or seller data. Keep them
/// out of the operator log even when the client receives a detailed error.
fn log_error(status: StatusCode) {
    let code = status.as_u16();
    if status.is_server_error() {
        warn!(target: "hellas_request", status = code, "gateway request failed");
    } else {
        info!(target: "hellas_request", status = code, "gateway refused request");
    }
}

/// Wrap an event stream as an SSE response. The stream IS the producer —
/// no spawn, no channel. When axum drops the response body the stream is
/// dropped, propagating drop-cancellation through every layer (decoder,
/// inference, broadcast subscriber, executor's per-running cancel token).
fn sse_response<S>(stream: S) -> Response
where
    S: Stream<Item = Result<Event, Infallible>> + Send + 'static,
{
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

fn sse_data<T: Serialize>(payload: &T) -> Event {
    let data = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    Event::default().data(data)
}

fn sse_event_data<T: Serialize>(event: &str, payload: &T) -> Event {
    let data = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    Event::default().event(event).data(data)
}

fn next_id(prefix: &str) -> String {
    let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{n}")
}

/// Whole seconds since the Unix epoch, as response `created` fields carry them.
fn unix_seconds(now: std::time::SystemTime) -> u64 {
    hellas_auth::authority::UnixMillis::from(now).0 / 1_000
}

fn work_error(error: WorkGatewayError) -> Response {
    let error: BackendError = error.into();
    payment_header(
        json_error(backend_status(&error), error.to_string()),
        &error,
    )
}

fn payment_header(mut response: Response, error: &BackendError) -> Response {
    if let BackendError::PaymentRequired(reason) = error {
        let code = match reason {
            PaymentRequired::ChannelCapacity => "channel_capacity_exhausted",
            PaymentRequired::BuyerFunds => "insufficient_buyer_funds",
        };
        response.headers_mut().insert(
            "x-hellas-payment-required",
            axum::http::HeaderValue::from_static(code),
        );
    }
    response
}

#[cfg(test)]
mod log_tests;
#[cfg(test)]
mod test_support;

#[cfg(any(test, feature = "test-support"))]
pub mod test_server;
