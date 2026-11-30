#![no_std]
#![forbid(unsafe_code)]
//! Deterministic settlement kernel for Hellas.
//!
//! A paid edge settles two independently authorized lanes against fixed collateral.

mod block;
mod canonical;
mod channel;
pub(crate) mod consts;
mod context;
mod deposit_scope;
mod error;
mod event;
pub use channel::*;
mod channel_state;
mod list;
mod network;
mod object;
mod primitive;
mod registry;
#[cfg(feature = "secp256k1")]
mod secp256k1;
mod state;
mod store;
mod terms;
mod tx;
mod verifier;
mod view;
#[cfg(feature = "webauthn")]
mod webauthn;
pub use deposit_scope::{CoinDelegation, DepositScope};
mod channel_job;
pub use channel_job::*;
mod work_timing;
pub use work_timing::WorkJobDeadlines;

pub use block::Block;
pub use canonical::{BufferWriter, Cursor, Decode, DecodeError, Encode, Writer};
pub use consts::{
    MAX_BLOCK_TIME_LEAD_MS, MAX_EDGE_INPUTS, MAX_EDGE_LIFETIME_BLOCKS, MAX_EDGE_OUTPUTS,
    MAX_PARTY_INPUTS, MAX_REGISTRY_CHUNKS, MAX_REGISTRY_MUTATIONS, MAX_START_VALIDITY_BLOCKS,
    MAX_WEBAUTHN_DATA_LENGTH, REGISTRY_CHUNK_DATA_CAPACITY,
};
pub use context::{BlockHash, BlockHeight, Context, Cost, Fees};
pub use error::{
    ApplyError, BatchError, InsertError, InvalidCloseReason, InvalidMoveReason, InvalidOpenReason,
    InvalidProofReason, InvalidReshapeReason, KernelResult, RecordFault,
};
pub use event::{ApplyOutcome, Diff, Event, EventKind};

pub use channel_state::*;
pub use list::List;
pub use network::{MAX_NETWORK_ID_LENGTH, NetworkId};
pub use object::{Coin, Edge, EdgeValues, Genesis, Parties, PartyKeys};
pub use primitive::{CoinId, EdgeId, Key, PayloadHash, ProtocolCode, Sig, TermsHash};
pub use registry::{
    MAX_REGISTRY_VALUE_LEN, RegistryChunk, RegistryChunkId, RegistryDiff, RegistryDiffError,
    RegistryMutation, RegistryNamespace, RegistryRecordTag,
};
#[cfg(feature = "secp256k1")]
pub use secp256k1::{Secp256k1Signer, Secp256k1SignerError, Secp256k1Verifier};
pub use state::State;
pub use store::{Batch, Store};
pub use terms::{Terms, TermsProfile};
pub use tx::{
    Auth, Authority, ChannelAction, CloseKind, CloseKindSet, Funding, Move, OpenFunding,
    OpenProjection, PartyAuth, Payout, Proof, Reshape, Tx, WebAuthnAssertion, WebAuthnData,
    open_projection, verify_party,
};
pub use verifier::SigVerifier;
pub use view::{Snapshot, View};
#[cfg(feature = "test-support")]
pub use webauthn::test_support;
#[cfg(feature = "webauthn")]
pub use webauthn::{
    SoftPasskey, SoftPasskeyError, WebAuthnError, p256_key, verify_webauthn_assertion,
};
