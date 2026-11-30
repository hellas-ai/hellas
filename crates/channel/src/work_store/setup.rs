//! Durable state for the channel-opening handshake.
//!
//! Each signed revision is committed before export (flushed in power mode);
//! recovery resumes from the
//! retained revision and decides from one coherent observed chain state.

use hellas_kernel::Cursor;
use hex::encode as hex;
use std::collections::BTreeSet;
use std::path::PathBuf;

use hellas_kernel::{CoinId, Edge, EdgeId, NetworkId, Side, SigVerifier, Tx};
use hellas_xet::XetFileHasher;

use crate::model::bundle::{ChannelSetup, SetupBundleError, SetupId};
use crate::model::setup::{WorkChannelDescriptor, WorkSetupError};
use crate::work_store::journal::{
    Journal, JournalError, JournalId, JournalKind, MAX_CHECKPOINT_BYTES,
};
use crate::work_store::{
    Applied, WorkStoreError, put_bytes, put_option, put_u64, take_bool, take_bytes, take_option,
};
use hellas_auth::Digest;

mod codec;
mod state;
mod store;

use codec::describes_bundle;
use store::check_bundle_signatures;
pub use store::{
    DiscoveredSetup, SetupDiscovery, SetupDiscoveryError, SetupStore, UnidentifiedSetup,
    discover_setups, setup_key,
};

/// Domain of the setup journal's key.
const SETUP_KEY: &[u8] = b"hellas.work.setup-journal-key.v2";

/// Why a setup record is not one this journal may hold.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetupStateError {
    /// The bundle did not decode, or is not the next revision of the
    /// one held.
    #[error(transparent)]
    Bundle(#[from] SetupBundleError),
    /// The bundle is over another network, or another channel, than this
    /// journal is keyed to.
    #[error("the bundle's {field} is not the one this journal is keyed to")]
    WrongChannel {
        /// Which field disagreed.
        field: &'static str,
    },
    /// A step was recorded from a stage that cannot take it.
    #[error("{step} cannot be recorded at revision {revision:?}")]
    WrongStage {
        /// Step that was attempted.
        step: &'static str,
        /// Revision the journal holds, if any.
        revision: Option<u8>,
    },
    /// Setup has already ended, one way or the other.
    #[error("setup has already ended: {0}")]
    Ended(SetupEnd),
    /// A record naming an edge the retained bundle does not produce.
    #[error("the record names payment edge {named:?}, not the retained {retained:?}")]
    WrongPaymentEdge {
        /// Edge the record named.
        named: EdgeId,
        /// Edge the retained bundle derives.
        retained: Option<EdgeId>,
    },
    /// Only a provider holds both transactions and submits them.
    #[error("{step} is a provider step, and this journal is a client's")]
    WrongRole {
        /// Step that was attempted.
        step: &'static str,
    },
    /// A record's bytes were not canonical.
    #[error("setup record is not canonical")]
    Malformed,
    /// An armed descriptor is not for the bundle stored beside it.
    #[error("the armed close descriptor does not describe its setup bundle")]
    DescriptorMismatch,
    /// The persisted or proposed close descriptor failed its structural
    /// policy checks.
    #[error(transparent)]
    Descriptor(#[from] WorkSetupError),
    /// An abort or fault cannot discard an Open that may still finalize.
    #[error("setup cannot end while a submitted Open is unresolved")]
    SubmittedOpenUnresolved,
}

/// How setup ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetupEnd {
    /// The funded channel edge is live. This is the only end that
    /// produces a channel.
    #[error("complete")]
    Complete,
    /// Setup stopped without spending the provider's deposit, and without
    /// anything to reconcile.
    #[error("aborted: {0}")]
    Aborted(SetupAbort),
    /// Setup stopped in a state no automatic step can leave.
    #[error("faulted: {0}")]
    Faulted(SetupFault),
}

/// Why setup stopped cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetupAbort {
    PaymentOpenExpired,
    PaymentFundingSpent,
}
impl core::fmt::Display for SetupAbort {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::PaymentOpenExpired => "channel open expired",
            Self::PaymentFundingSpent => "funding spent",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupFault {
    UnexplainedState,
}
impl core::fmt::Display for SetupFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("channel state disagrees with signed setup")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupDecision {
    Complete,
    AwaitingCounterparty,
    SubmitPayment,
    Abort(SetupAbort),
    Fault(SetupFault),
}

#[derive(Clone, Copy, Debug)]
pub struct ObservedSetup<'a> {
    pub height: u64,
    pub payment: Option<&'a Edge>,
    pub live_funding: &'a BTreeSet<CoinId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupObservation {
    height: u64,
    payment_live: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupRecord {
    /// The original offer and authenticated peer, durable with revision one.
    Offer {
        peer: [u8; 32],
        offer: Box<crate::model::offer::SignedPaidOffer>,
    },
    /// One revision of the handshake, written before the signature it
    /// carries is exported.
    Bundle {
        /// The revision's exact canonical bytes.
        bundle: Vec<u8>,
    },
    /// An executable revision and everything close-only recovery needs,
    /// committed together before that revision is returned to the peer.
    ArmedBundle {
        /// The revision's exact canonical bytes.
        bundle: Vec<u8>,
        /// The admitted descriptor recovered without operator configuration.
        close_descriptor: Box<WorkChannelDescriptor>,
    },
    /// A certified read showed an edge live that this journal had not
    /// seen live.
    Observed(SetupObservation),
    /// The provider is about to submit the signed Open.
    PaymentSubmitted,
    /// The payment edge was first seen live, by proof, at this block.
    Complete {
        /// The payment edge the retained bundle derives.
        payment_edge: EdgeId,
        /// Height of the certified read that first showed the edge.
        origin_height: u64,
        /// Payload digest of that block.
        origin_payload: [u8; 32],
    },
    /// Setup ended without a channel.
    Ended {
        /// Why.
        outcome: SetupEnd,
    },
}

mod tag {
    pub(super) const BUNDLE: u8 = 0;
    pub(super) const PAYMENT_SUBMITTED: u8 = 1;
    pub(super) const COMPLETE: u8 = 2;
    pub(super) const ENDED: u8 = 3;
    pub(super) const ARMED_BUNDLE: u8 = 4;
    pub(super) const OBSERVED: u8 = 5;
    pub(super) const OFFER: u8 = 6;
}
const fn end_to_code(end: SetupEnd) -> u8 {
    match end {
        SetupEnd::Complete => 0,
        SetupEnd::Aborted(SetupAbort::PaymentOpenExpired) => 1,
        SetupEnd::Aborted(SetupAbort::PaymentFundingSpent) => 2,
        SetupEnd::Faulted(SetupFault::UnexplainedState) => 3,
    }
}
const fn end_from_code(code: u8) -> Option<SetupEnd> {
    Some(match code {
        0 => SetupEnd::Complete,
        1 => SetupEnd::Aborted(SetupAbort::PaymentOpenExpired),
        2 => SetupEnd::Aborted(SetupAbort::PaymentFundingSpent),
        3 => SetupEnd::Faulted(SetupFault::UnexplainedState),
        _ => return None,
    })
}

/// Where this endpoint first saw the channel it opens.
///
/// Recorded locally, by each party for itself: the certified read that
/// first showed the payment edge live and leased. It is the channel
/// journal's starting cursor and nothing else, so two parties may record
/// different heights for the same channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupOrigin {
    /// The payment edge the handshake produced.
    pub payment_edge: EdgeId,
    /// Height of the read that first showed it.
    pub height: u64,
    /// Payload digest of that block.
    pub payload: [u8; 32],
}

/// Everything the handshake has durably reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupState {
    offer: Option<([u8; 32], crate::model::offer::SignedPaidOffer)>,
    network: NetworkId,
    setup_id: SetupId,
    side: Side,
    bundle: Option<ChannelSetup>,
    bundle_bytes: Vec<u8>,
    close_descriptor: Option<WorkChannelDescriptor>,
    unresolved_payment_open: bool,
    observed_height: Option<u64>,
    payment_finalized: bool,
    origin: Option<SetupOrigin>,
    end: Option<SetupEnd>,
}
