//! Durable endpoint state of paid channels, in the home database.
//!
//! Each transition is committed before its signature or result is released.
//! Crash durability survives process crashes; OS crashes or power loss may roll
//! back recent commits with no time bound. Power durability also flushes each commit.
//! One process at a time changes a channel. The store does not prevent a caller
//! from sending before committing, nor protect against rollback of its backing
//! storage.

pub mod channel;
pub mod grant;
pub mod setup;

pub use channel::{
    Channel, ChannelRecord, ChannelStateError, ChannelStore, EdgeConsumed, FinalizedHeight,
    Funding, JobBook, JobPhase, JobStage, JobState, JobTerminal, PaidCertificate, PaymentFunding,
    ReceiptSettlement, TerminalOutcome,
};
pub(crate) use setup::SetupDecision;
pub use setup::{
    FundingSplit, Reservation, SetupDriver, SetupOrigin, SetupResources, SetupState,
    SetupStateError, Setups, Wallet,
};

/// Why a durable step could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum WorkStoreError {
    #[error(transparent)]
    Content(#[from] hellas_store::content::Error),
    #[error(
        "cannot restore the content kept for job {} on channel {} (tree {tree}): {source}", job.id, job.channel
    )]
    Restore {
        job: Box<hellas_store::content::JobId>,
        tree: hellas_rpc::ContentId,
        source: hellas_store::content::Error,
    },
    #[error(transparent)]
    Database(#[from] hellas_storage::home::DatabaseError),
    #[error("the channel store is closed, or its last write did not finish")]
    Stale,
    /// The setup step is not one this opening may take.
    #[error(transparent)]
    Setup(#[from] SetupStateError),
    /// The channel step is not one this state may take.
    #[error(transparent)]
    Channel(#[from] ChannelStateError),
}

impl From<sqlx::Error> for WorkStoreError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error.into())
    }
}

/// What an endpoint does in one job: pay for it (`Client`) or execute it
/// (`Provider`). A paid channel derives it per job from the job's worker side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The party that pays for this job.
    Client,
    /// The party that executes a job.
    Provider,
}

/// Whether applying a record changed anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// The state moved, so it must be saved.
    Changed,
    /// The state already held exactly this. Nothing is written, and the
    /// retry returns what the first call did.
    Redundant,
}
