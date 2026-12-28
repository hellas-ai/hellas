//! Provider-wide grant accounting; its budgets run on the admission book.
mod administration;
mod admission;
pub use admission::{AdmissionRecord, ExecutionRecord};
mod catalogue;
pub use catalogue::PaidResourceError;
mod database;
pub(crate) mod db;
#[cfg(feature = "test-support")]
pub use db::CommitHook;
mod client;
pub(crate) mod decision;
pub(crate) mod delivery;
mod execution;
pub mod refusal;
pub(crate) use administration::{BindRecord, WorkMutation, WorkRecord};
pub use administration::{
    WORK_ALLOWANCE_CONFIGURE, WORK_ALLOWANCE_READ, WORK_BUDGET_CONFIGURE, WORK_GENERATION_RESET,
    WORK_OFFER_EXPORT, WORK_PAID_POLICY_CONFIGURE, WORK_RESOURCE_REPAIR,
};
pub use client::{GrantClientStore, GrantWorkInspection};
pub(crate) use decision::{
    CompleteOutcome, GrantCommand, GrantDecision, GrantDuplicate, GrantEffect, GrantFacts,
    decide_grant,
};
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
    Storage(#[from] hellas_channel::work_store::StorageError),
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

/// Comparable error categories; the error retains the detailed cause and context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeStoreErrorKind {
    Uninitialized,
    AlreadyInitialized,
    MissingProvider,
    MissingMachine,
    ProviderBound,
    Authority,
    Io,
    WriterPoisoned,
    ClockJump,
    Completion,
    Task,
    Storage,
    Channel,
    Grant,
    Ledger,
    Refused,
    Resource,
    Input,
    PaidResource,
    Malformed,
}
impl NodeStoreError {
    /// Propagate uncertain commits through completion and service errors.
    pub fn storage_outcome(&self) -> Option<hellas_channel::work_store::StorageOutcome> {
        match self {
            Self::Storage(error) => Some(error.outcome()),
            Self::WriterPoisoned => Some(hellas_channel::work_store::StorageOutcome::Uncertain),
            Self::Completion(source) => source.storage_outcome(),
            _ => None,
        }
    }

    pub fn kind(&self) -> NodeStoreErrorKind {
        match self {
            Self::Uninitialized => NodeStoreErrorKind::Uninitialized,
            Self::AlreadyInitialized => NodeStoreErrorKind::AlreadyInitialized,
            Self::MissingProvider => NodeStoreErrorKind::MissingProvider,
            Self::MissingMachine => NodeStoreErrorKind::MissingMachine,
            Self::ProviderBound => NodeStoreErrorKind::ProviderBound,
            Self::Authority(_) => NodeStoreErrorKind::Authority,
            Self::Io(_) => NodeStoreErrorKind::Io,
            Self::WriterPoisoned => NodeStoreErrorKind::WriterPoisoned,
            Self::ClockJump => NodeStoreErrorKind::ClockJump,
            Self::Completion(_) => NodeStoreErrorKind::Completion,
            Self::Task(_) => NodeStoreErrorKind::Task,
            Self::Storage(_) => NodeStoreErrorKind::Storage,
            Self::Channel(_) => NodeStoreErrorKind::Channel,
            Self::Grant(_) => NodeStoreErrorKind::Grant,
            Self::Ledger(_) => NodeStoreErrorKind::Ledger,
            Self::Refused(_) => NodeStoreErrorKind::Refused,
            Self::Resource(_) => NodeStoreErrorKind::Resource,
            Self::Input(_) => NodeStoreErrorKind::Input,
            Self::PaidResource(_) => NodeStoreErrorKind::PaidResource,
            Self::Malformed => NodeStoreErrorKind::Malformed,
        }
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
pub(crate) mod tests;
