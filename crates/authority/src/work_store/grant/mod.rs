//! Provider-wide grant journal; its budgets run on the admission book.
mod administration;
mod admission;
pub use admission::{AdmissionRecord, ExecutionRecord};
mod catalogue;
pub use catalogue::PaidResourceError;
mod checkpoint;
mod client;
mod codec;
pub(crate) mod delivery;
mod execution;
pub mod refusal;
pub(crate) use administration::{BindRecord, WorkMutation, WorkRecord};
pub use administration::{
    WORK_ALLOWANCE_CONFIGURE, WORK_ALLOWANCE_READ, WORK_BUDGET_CONFIGURE, WORK_GENERATION_RESET,
    WORK_OFFER_EXPORT, WORK_PAID_POLICY_CONFIGURE, WORK_RESOURCE_REPAIR,
};
#[cfg(feature = "test-support")]
pub use client::test_support::CommitHook;
pub use client::{GrantClientStore, GrantWorkStatus};
pub mod ledger;
use crate::model::grant::{ChannelId, GrantJobAuthorizationV1};
use hellas_auth::Signature;
use hellas_auth::authority::GrantId;
use serde::{Deserialize, Serialize};

pub use hellas_channel::work_store::grant::{
    GrantChannelState, GrantOutcome, GrantTerminal, SignedResult,
};
mod clock;
mod state;
pub(crate) mod store;
pub use state::State;
pub use store::{NodeStore, OwnerApproval, PreparedBootstrap, StartupLock};

#[derive(Debug, thiserror::Error)]
pub enum NodeStoreError {
    #[error("node authority has not been initialized; explicit offline bootstrap is required")]
    Uninitialized,
    #[error("node bootstrap requires an empty state directory")]
    AlreadyInitialized,
    #[error("node has no configured Work provider")]
    MissingProvider,
    #[error("node has no configured Work machine capacity")]
    MissingMachine,
    #[error("provider already bound")]
    ProviderBound,
    #[error(transparent)]
    Authority(#[from] hellas_auth::authority::AuthorityError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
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
    Journal(#[from] super::journal::JournalError),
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
    #[error(transparent)]
    PaidResource(#[from] PaidResourceError),
    #[error("malformed grant journal state")]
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

impl From<hellas_rpc::protocol::value::BoundedCborError> for NodeStoreError {
    fn from(error: hellas_rpc::protocol::value::BoundedCborError) -> Self {
        use hellas_rpc::protocol::value::BoundedCborError;
        match error {
            BoundedCborError::OutputLimit => {
                crate::model::grant::records::GrantError::StateCapacity.into()
            }
            BoundedCborError::InputLimit | BoundedCborError::Invalid(_) => Self::Malformed,
        }
    }
}

#[cfg(test)]
mod tests;
