use hellas_channel::work::BackendFault;
use hellas_fetch::http::HttpRequestError;
use hellas_rpc::{
    fetch::FetchProtocolError,
    protocol::{invocation::output::OutputError, value::CanonicalDecodeError},
};
use hellas_wire::{WireCode, WireStatus};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ExecutorError {
    #[error(transparent)]
    Backend(#[from] BackendFault),
    #[error("worker exited without acknowledging completion")]
    Completion(#[source] tokio::sync::oneshot::error::RecvError),
    #[error("executor channel closed")]
    ChannelClosed,
    #[error("{0}")]
    ResourceExhausted(String),
    #[error("invalid execution input: {0}")]
    InvalidInput(String),
    #[error("invalid execution input: {0}")]
    Decode(#[from] CanonicalDecodeError),
    #[error("invalid execution input: {0}")]
    FetchInput(#[from] FetchProtocolError),
    #[error("invalid execution input: {0}")]
    HttpRequest(#[from] HttpRequestError),
    #[error("invalid execution output: {0}")]
    Output(#[from] OutputError),
    #[error("execution failed: {0}")]
    Execution(String),
    #[error("content not found: {0}")]
    ContentNotFound(String),
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("invalid token payload: {0}")]
    InvalidTokenPayload(String),
}
impl From<ExecutorError> for BackendFault {
    fn from(error: ExecutorError) -> Self {
        match error {
            ExecutorError::Backend(fault) => fault,
            error => Self::caused_by(error),
        }
    }
}
impl From<ExecutorError> for WireStatus {
    fn from(err: ExecutorError) -> Self {
        let code = match &err {
            ExecutorError::ResourceExhausted(_) => WireCode::ResourceExhausted,
            ExecutorError::InvalidInput(_)
            | ExecutorError::Decode(_)
            | ExecutorError::FetchInput(_)
            | ExecutorError::HttpRequest(_)
            | ExecutorError::Output(_)
            | ExecutorError::InvalidTokenPayload(_) => WireCode::InvalidArgument,
            ExecutorError::PolicyDenied(_) => WireCode::PermissionDenied,
            ExecutorError::ContentNotFound(_) => WireCode::NotFound,
            ExecutorError::Completion(_)
            | ExecutorError::Backend(_)
            | ExecutorError::ChannelClosed
            | ExecutorError::Execution(_) => WireCode::Internal,
        };
        WireStatus::new(code, err.to_string())
    }
}
