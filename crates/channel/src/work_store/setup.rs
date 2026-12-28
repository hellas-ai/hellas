//! Durable state for the channel-opening handshake.
//!
//! Each signed revision is committed before export (flushed in power mode);
//! recovery resumes from the retained revision and decides from one coherent observed chain state.

use hex::encode as hex;
use std::collections::BTreeSet;
use std::path::PathBuf;

use hellas_kernel::{CoinId, Edge, EdgeId, NetworkId, Side, SigVerifier, Tx};
use hellas_xet::XetFileHasher;

use crate::model::bundle::{ChannelSetup, SetupBundleError, SetupId};
use crate::model::setup::{WorkChannelDescriptor, WorkSetupError};
use crate::work_store::{Applied, StorageError, WorkStoreError};
use hellas_auth::Digest;

mod state;
mod store;

pub(in crate::work_store) use store::check_signatures;
pub(in crate::work_store) use store::read_binding;
#[cfg(any(test, feature = "test-support"))]
pub(in crate::work_store) use store::seed_binding;
pub use store::{
    DiscoveredSetup, SetupDiscovery, SetupDiscoveryError, SetupStore, UnidentifiedSetup,
    discover_setups,
};

/// Domain separator for per-setup writer locks.
const SETUP_KEY: &[u8] = b"hellas.work.setup-journal-key.v2";

/// Why a setup fact or transition cannot be accepted.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetupStateError {
    /// The bundle did not decode, or is not the next revision of the
    /// one held.
    #[error(transparent)]
    Bundle(#[from] SetupBundleError),
    /// The bundle is over another network, or another channel, than this
    /// setup is keyed to.
    #[error("the bundle's {field} is not the one this setup is keyed to")]
    WrongChannel {
        /// Which field disagreed.
        field: &'static str,
    },
    /// A step was recorded from a stage that cannot take it.
    #[error("{step} cannot be recorded at revision {revision:?}")]
    WrongStage {
        /// Step that was attempted.
        step: &'static str,
        /// Revision the endpoint holds, if any.
        revision: Option<u8>,
    },
    /// Setup has already ended, one way or the other.
    #[error("setup has already ended: {0}")]
    Ended(SetupEnd),
    /// A record naming an edge the retained bundle does not produce.
    #[error("the record names edge {named:?}, not the retained {retained:?}")]
    WrongEdge {
        /// Edge the record named.
        named: EdgeId,
        /// Edge the retained bundle derives.
        retained: Option<EdgeId>,
    },
    /// Only a provider holds both transactions and submits them.
    #[error("{step} is a provider step, and this setup is a client's")]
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
    OpenExpired,
    FundingSpent,
}
impl core::fmt::Display for SetupAbort {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::OpenExpired => "channel open expired",
            Self::FundingSpent => "funding spent",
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
    SubmitOpen,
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
    edge_live: bool,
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
    /// A certified read showed an edge live that this endpoint had not
    /// seen live.
    Observed(SetupObservation),
    /// The endpoint has committed its intent to submit the signed Open.
    OpenSubmissionStarted,
    /// The edge was first seen live, by proof, at this block.
    Complete {
        /// The edge the retained bundle derives.
        edge: EdgeId,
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

impl SetupRecord {
    /// Only new signed commitments need admission capacity. Observation, close
    /// and submission facts discharge obligations already accounted for.
    pub(in crate::work_store) const fn is_new_work(&self) -> bool {
        matches!(
            self,
            Self::Bundle { .. } | Self::ArmedBundle { .. } | Self::Offer { .. }
        )
    }
}

const fn end_to_code(end: SetupEnd) -> u8 {
    match end {
        SetupEnd::Complete => 0,
        SetupEnd::Aborted(SetupAbort::OpenExpired) => 1,
        SetupEnd::Aborted(SetupAbort::FundingSpent) => 2,
        SetupEnd::Faulted(SetupFault::UnexplainedState) => 3,
    }
}
const fn end_from_code(code: u8) -> Option<SetupEnd> {
    Some(match code {
        0 => SetupEnd::Complete,
        1 => SetupEnd::Aborted(SetupAbort::OpenExpired),
        2 => SetupEnd::Aborted(SetupAbort::FundingSpent),
        3 => SetupEnd::Faulted(SetupFault::UnexplainedState),
        _ => return None,
    })
}

/// Where this endpoint first saw the channel it opens.
///
/// Each endpoint records the first certified block where it saw the edge live.
/// Its cursor starts there, so the endpoints may have different origins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupOrigin {
    /// The edge the handshake produced.
    pub edge: EdgeId,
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
    open_submission_pending: bool,
    observed_height: Option<u64>,
    open_finalized: bool,
    origin: Option<SetupOrigin>,
    end: Option<SetupEnd>,
}

#[test]
fn setup_end_codes_are_exact() {
    for (code, end) in [
        (0, SetupEnd::Complete),
        (1, SetupEnd::Aborted(SetupAbort::OpenExpired)),
        (2, SetupEnd::Aborted(SetupAbort::FundingSpent)),
        (3, SetupEnd::Faulted(SetupFault::UnexplainedState)),
    ] {
        assert_eq!(end_to_code(end), code);
        assert_eq!(end_from_code(code), Some(end));
    }
    assert_eq!(end_from_code(4), None);
}
