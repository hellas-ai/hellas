//! How one paid channel is opened, from the provider's offer to the channel.
//!
//! A step is saved before the signature or transaction it allows can leave,
//! so an endpoint that stopped at any point resumes from the database.

use hellas_kernel::{EdgeId, Side, Tx};
use hellas_rpc::protocol::value::decode_dag_cbor;

use crate::model::bundle::{ChannelSetup, SetupBundleError, SetupId};
use crate::model::offer::{PaidOfferError, SignedPaidOffer};
use crate::model::setup::{WorkChannelDescriptor, WorkSetupError};
use crate::work_store::WorkStoreError;

mod funding;
mod state;
mod store;

pub use funding::{FundingSplit, Reservation, Wallet};
pub use state::SetupState;
pub use store::{SetupDriver, SetupResources, Setups};

/// Why an opening does not take a step.
#[derive(Debug, thiserror::Error)]
pub enum SetupStateError {
    #[error(transparent)]
    Offer(#[from] PaidOfferError),
    /// The revision has a bad signature, or changes what was already signed.
    #[error(transparent)]
    Bundle(#[from] SetupBundleError),
    #[error(transparent)]
    Policy(#[from] WorkSetupError),
    #[error("this opening already holds another offer")]
    OtherOffer,
    #[error("the read is of another channel than this opening's")]
    OtherChannel,
    #[error("the opening expired")]
    Expired,
    #[error("this home has no such opening")]
    Missing,
    #[error("the stored opening is malformed")]
    Malformed,
}

/// How far an opening got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetupStage {
    /// No channel yet. Once this side has signed, one can open until the horizon.
    Opening,
    Complete(SetupOrigin),
    /// It ended without a channel.
    Expired,
}

/// Where this endpoint first saw the channel live. Its channel starts
/// there, so the two endpoints may have different origins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupOrigin {
    pub edge: EdgeId,
    pub height: u64,
    pub payload: [u8; 32],
}

/// What one certified read tells the endpoint to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SetupDecision {
    /// Nothing until the other side or the chain moves.
    Wait,
    SubmitOpen(Box<Tx>),
    Complete(SetupOrigin),
    Expired,
}
