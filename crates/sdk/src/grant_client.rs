//! Private grant sessions live in `hellas_client::grant`, so a device can use
//! them without this crate's host parts. This path is kept for callers.
pub use hellas_client::grant::*;

#[cfg(all(test, feature = "gateway"))]
use {
    futures::StreamExt,
    hellas_auth::{
        Digest,
        authority::{GrantId, UnixMillis},
    },
    hellas_authority::{
        grant_service::GrantService,
        model::grant::{ChannelId, GrantJobAuthorizationV1, grant_work_id, records::SignedOffer},
    },
    hellas_channel::model::work::PrivateRecord,
    hellas_client::ProviderTrustAnchor,
    hellas_rpc::{
        ProviderEnrollmentBundle,
        pb::work::{
            AcceptWorkRequest, AcceptWorkResponse, GrantRefusalCode, GrantTerminalMetadata,
            GrantTerminalState, WorkRefusalCode, WorkRefused, WorkRoute, accept_work_response,
        },
        protocol::invocation::PreparedInvocation,
    },
    hellas_wire::{StreamTransport as _, iroh::IrohTransport},
    iroh::Endpoint,
    std::sync::Arc,
};

#[cfg(all(test, feature = "gateway"))]
type Result<T> = std::result::Result<T, GrantClientError>;
#[cfg(all(test, feature = "gateway"))]
use hellas_client::grant::link::WorkLink;

#[cfg(all(test, feature = "gateway"))]
pub(crate) mod tests;
