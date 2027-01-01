use std::error::Error as StdError;

use hellas_rpc::fetch::FetchProtocolError;
use hellas_wire::WireStatus;
use thiserror::Error;

pub type ClientResult<T> = Result<T, ClientError>;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("execution requires a grant-funded or payment-funded Work channel")]
    FundingRequired,
    #[error("{0}")]
    Protocol(String),
    #[error("{context}")]
    Source {
        context: String,
        #[source]
        source: Box<dyn StdError + Send + Sync + 'static>,
    },
    #[cfg(feature = "iroh")]
    #[error("cannot connect to provider {provider}: {source}")]
    Connect {
        provider: iroh::EndpointId,
        source: iroh::endpoint::ConnectError,
    },
    #[error("{context}")]
    Wire {
        context: String,
        #[source]
        source: WireStatus,
    },
    #[error(transparent)]
    External(Box<dyn StdError + Send + Sync + 'static>),
    #[error("fetch stream envelope decode failed")]
    FetchStreamEnvelope {
        #[source]
        source: hellas_rpc::stream::StreamEnvelopeError,
    },
    #[error("fetch transcript verification failed")]
    FetchTranscript {
        #[source]
        source: FetchProtocolError,
    },
}

impl ClientError {
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol(message.into())
    }

    pub fn source(
        context: impl Into<String>,
        source: impl StdError + Send + Sync + 'static,
    ) -> Self {
        Self::Source {
            context: context.into(),
            source: Box::new(source),
        }
    }

    pub fn wire(context: impl Into<String>, source: WireStatus) -> Self {
        Self::Wire {
            context: context.into(),
            source,
        }
    }

    pub fn external(source: impl StdError + Send + Sync + 'static) -> Self {
        Self::External(Box::new(source))
    }
}

#[cfg(feature = "iroh")]
pub(crate) trait ClientContext<T> {
    fn client_context(self, context: impl Into<String>) -> ClientResult<T>;
}

#[cfg(feature = "iroh")]
impl<T, E> ClientContext<T> for Result<T, E>
where
    E: StdError + Send + Sync + 'static,
{
    fn client_context(self, context: impl Into<String>) -> ClientResult<T> {
        self.map_err(|source| ClientError::source(context, source))
    }
}
