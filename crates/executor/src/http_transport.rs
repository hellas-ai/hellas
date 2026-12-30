//! The one boundary between a bound route and the network.
use std::future::Future;
use std::pin::Pin;

use futures_core::Stream;
use hellas_fetch::http::{HttpFetchRequest, HttpFraming};
use hellas_rpc::{
    InputCommitment, fetch::FetchPayloadError, protocol::invocation::fetch::CredentialSelection,
};

pub type FetchProviderResult<T> = Result<T, FetchProviderError>;
pub type FetchProviderStream =
    Pin<Box<dyn Stream<Item = FetchProviderResult<Vec<u8>>> + Send + 'static>>;

/// Closed, still-untrusted claims extracted from an HTTP response before its
/// body is read. This is deliberately not a header map; the route decides
/// which claims are valid and may be signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponseHead {
    pub framing: HttpFraming,
    pub dropped_non_ascii: bool,
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

pub struct FetchProviderResponse {
    pub head: HttpResponseHead,
    pub stream: FetchProviderStream,
}

pub type FetchProviderFuture<'a> =
    Pin<Box<dyn Future<Output = FetchProviderResult<FetchProviderResponse>> + Send + 'a>>;

/// Sends one checked request and returns its response, whose body is read only
/// as it is pulled. Dropping the future or the stream aborts the exchange.
pub trait HttpTransport: Send + Sync + 'static {
    fn run(&self, request: CheckedHttpRequest) -> FetchProviderFuture<'_>;
}

/// A caller-signed request bound to its route, contract and admission. Only
/// executor dispatch makes one, and sends it on the route that checked it.
#[derive(Clone)]
pub struct CheckedHttpRequest {
    pub(crate) http: HttpFetchRequest,
    pub(crate) credentials: Option<CredentialSelection>,
    pub(crate) input_commitment: InputCommitment,
}

impl CheckedHttpRequest {
    pub const fn http(&self) -> &HttpFetchRequest {
        &self.http
    }

    /// The only seller credential headers the sender may resolve. `None` for
    /// generic egress.
    pub const fn credentials(&self) -> Option<&CredentialSelection> {
        self.credentials.as_ref()
    }

    /// Commits to the complete caller-signed input, so a retry of one
    /// submission keeps its key and another submission never shares it.
    pub fn idempotency_key(&self) -> String {
        self.input_commitment.digest().to_string()
    }
}

/// Why a provider call did not complete. [`Self::CallerLimit`] and
/// [`Self::Rejected`] are the caller's: its own signed limit, or an upstream
/// refusal of its request. [`Self::Unavailable`] means the upstream could not
/// be reached or failed before producing any response, so it did no work.
/// Every other failure is evidence against the provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchProviderErrorKind {
    Failed,
    CallerLimit,
    Rejected,
    Unavailable,
}

/// A provider error carries a closed attribution alongside its message.
/// [`crate::BoundHttpRoute`] refuses other routes before a transport is
/// invoked, so there is no "not my route" rejection variant.
#[derive(Debug, thiserror::Error)]
#[error("fetch provider failed: {message}")]
pub struct FetchProviderError {
    kind: FetchProviderErrorKind,
    message: String,
}

impl From<FetchPayloadError> for FetchProviderError {
    fn from(error: FetchPayloadError) -> Self {
        Self::failed(error.to_string())
    }
}

impl FetchProviderError {
    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            kind: FetchProviderErrorKind::Failed,
            message: message.into(),
        }
    }

    /// The upstream was unreachable or failed before producing any response.
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: FetchProviderErrorKind::Unavailable,
            message: message.into(),
        }
    }

    /// The upstream answered the request with a client error before any output.
    pub fn rejected(message: impl Into<String>) -> Self {
        Self {
            kind: FetchProviderErrorKind::Rejected,
            message: message.into(),
        }
    }

    /// The caller's signed byte cap rejected bytes before they were yielded.
    pub fn caller_limit(message: impl Into<String>) -> Self {
        Self {
            kind: FetchProviderErrorKind::CallerLimit,
            message: message.into(),
        }
    }

    pub const fn kind(&self) -> FetchProviderErrorKind {
        self.kind
    }
}
