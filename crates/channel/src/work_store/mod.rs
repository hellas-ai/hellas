//! Transactional endpoint state for setup and paid channels.
//!
//! Each transition is committed before its signature or result is released.
//! Crash durability survives process crashes; OS crashes or power loss may roll
//! back recent commits with no time bound. Power durability also flushes each commit.
//! Cold open rechecks retained evidence. Each book has one writer.
//! The store does not prevent a caller from sending before committing, nor
//! protect against rollback of its backing storage.

pub mod channel;
#[cfg(test)]
mod crash;
pub(crate) mod decision;
pub mod facts;
pub mod grant;
pub mod setup;

use hellas_kernel::Cursor;

pub use channel::{
    Channel, ChannelRecord, ChannelStateError, ChannelStore, EdgeConsumed, FinalizedHeight,
    Funding, JobBook, JobPhase, JobState, JobTerminal, PaidCertificate, PaymentFunding,
    ReceiptSettlement, TerminalOutcome, scan_initialized_channels,
};
pub use facts::{StorageError, StorageOutcome};

/// Local role in one work exchange, independent of which endpoint opened it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client = 1,
    Provider = 2,
}
pub use setup::{
    DiscoveredSetup, ObservedSetup, SetupAbort, SetupDecision, SetupDiscovery, SetupDiscoveryError,
    SetupEnd, SetupFault, SetupObservation, SetupOrigin, SetupRecord, SetupState, SetupStateError,
    SetupStore, UnidentifiedSetup, discover_setups,
};

/// Why a durable step could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum WorkStoreError {
    #[error(transparent)]
    Content(#[from] hellas_store::content::Error),
    /// The database could not be accessed or its writer was lost.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The setup step is not one this handshake may take.
    #[error(transparent)]
    Setup(#[from] SetupStateError),
    /// The channel step is not one this state may take.
    #[error(transparent)]
    Channel(#[from] ChannelStateError),
}

impl From<sqlx::Error> for WorkStoreError {
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(error.into())
    }
}

/// Whether applying a record changed anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// The state moved, so the candidate must be committed.
    Changed,
    /// The state already held exactly this. Nothing is written, and the
    /// retry returns what the first call did.
    Redundant,
}

pub(crate) fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// Writes one optional body behind a presence byte.
pub(crate) fn put_option<T>(
    out: &mut Vec<u8>,
    value: Option<&T>,
    body: impl FnOnce(&mut Vec<u8>, &T),
) {
    match value {
        None => out.push(0),
        Some(value) => {
            out.push(1);
            body(out, value);
        }
    }
}

/// Reads back exactly what [`put_option`] wrote.
pub(crate) fn take_option<T, E>(
    cursor: &mut Cursor<'_>,
    malformed: E,
    body: impl FnOnce(&mut Cursor<'_>) -> Result<T, E>,
) -> Result<Option<T>, E> {
    match cursor.byte() {
        Some(0) => Ok(None),
        Some(1) => body(cursor).map(Some),
        _ => Err(malformed),
    }
}
