//! The provider's grants; their budgets run on the admission book.
mod administration;
mod admission;
pub use admission::{AdmissionRecord, ExecutionRecord};
mod catalogue;
mod client;
mod codec;
pub(crate) mod delivery;
mod execution;
pub mod refusal;
pub use administration::{
    WORK_ALLOWANCE_CONFIGURE, WORK_ALLOWANCE_READ, WORK_BUDGET_CONFIGURE, WORK_GENERATION_RESET,
    WORK_OFFER_EXPORT, WORK_PAID_POLICY_CONFIGURE, WORK_RESOURCE_REPAIR,
};
#[cfg(feature = "test-support")]
pub use client::test_support::CommitHook;
pub use client::{AcceptedGrant, CheckedGrant, GrantClientStore, GrantWorkStatus};
pub mod ledger;
use crate::model::grant::{ChannelId, GrantJobAuthorizationV1};
use hellas_auth::Signature;
use hellas_auth::authority::GrantId;

pub use hellas_channel::work_store::grant::{
    GrantChannelState, GrantOutcome, GrantTerminal, SignedResult,
};
mod clock;
mod state;
pub(crate) mod store;
pub(crate) use state::Granted;
pub use state::State;
pub use store::{NodeStore, OwnerApproval, PreparedBootstrap, ProviderLease};

#[derive(Debug, thiserror::Error)]
pub enum NodeStoreError {
    #[error("node authority has not been initialized; explicit offline bootstrap is required")]
    Uninitialized,
    #[error("this home already has a provider")]
    AlreadyInitialized,
    #[error("this home's provider belongs to another network")]
    Network,
    #[error("the provider's store was closed")]
    Closed,
    #[error("node has no configured Work provider")]
    MissingProvider,
    #[error("provider already bound")]
    ProviderBound,
    #[error(transparent)]
    Authority(#[from] hellas_auth::authority::AuthorityError),
    #[error("grant writer lock was poisoned")]
    WriterPoisoned,
    #[error(
        "clock advanced beyond elapsed runtime; correct system UTC or restart the node after verifying it"
    )]
    ClockJump,
    #[error("grant completion failed: {0}")]
    Completion(#[source] std::sync::Arc<NodeStoreError>),
    #[error("grant execution task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
    #[error(transparent)]
    Database(#[from] hellas_storage::home::DatabaseError),
    #[error(transparent)]
    Channel(#[from] super::ChannelStateError),
    #[error(transparent)]
    Grant(#[from] crate::model::grant::records::GrantError),
    #[error(transparent)]
    Ledger(#[from] ledger::LedgerError),
    /// The wire carries its code and the limit that did not fit.
    #[error("admission refused: {}", .0.why)]
    Refused(hellas_admission::Refusal),
    #[error(transparent)]
    Resource(#[from] hellas_fetch::resource::TemplateError),
    #[error(transparent)]
    Input(hellas_channel::model::work::PaidWorkError),
    #[error("a paid Fetch offer must carry exactly its resource's current terms")]
    PaidResource,
    #[error("malformed grant state")]
    Malformed,
}

impl From<hellas_channel::model::work::PaidWorkError> for NodeStoreError {
    fn from(error: hellas_channel::model::work::PaidWorkError) -> Self {
        if let hellas_channel::model::work::PaidWorkError::Body(cause) = &error
            && let Some(resource) = cause.resource
        {
            return Self::Resource(resource);
        }
        Self::Input(error)
    }
}

impl From<sqlx::Error> for NodeStoreError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error.into())
    }
}

#[cfg(test)]
mod tests;
