//! Kernel error vocabulary.

use crate::primitive::{CoinId, EdgeId};
use crate::registry::RegistryChunkId;

/// Public kernel result type.
pub type KernelResult<T, E = ApplyError> = core::result::Result<T, E>;

/// Error returned when an ordered operation batch fails.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct BatchError {
    index: usize,
    source: ApplyError,
}

impl BatchError {
    pub(crate) const fn new(index: usize, source: ApplyError) -> Self {
        Self { index, source }
    }

    /// Returns the index of the failed operation.
    #[must_use]
    pub const fn index(self) -> usize {
        self.index
    }

    /// Returns the operation error.
    #[must_use]
    pub const fn source(self) -> ApplyError {
        self.source
    }
}

/// Reason an insert into a [`crate::Batch`] failed.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum InsertError {
    /// The target slot is already occupied.
    Exists,

    /// The store cannot accept the requested identifier.
    Unavailable,
}

/// Error returned when a [`crate::Tx`] cannot be applied.
///
/// Most variants describe ordinary user-input rejections — bad funding,
/// unknown ids, mismatched payouts. The [`Self::CoinChanged`],
/// [`Self::EdgeChanged`], and fold-phase [`Self::MissingCoin`] /
/// [`Self::MissingEdge`] paths instead signal a [`crate::Batch`] contract
/// violation: the kernel reads a slot during validation, then the same
/// slot returns different bytes (or nothing) during fold without any
/// intervening kernel write. The kernel surfaces these as recoverable
/// errors rather than panicking so a misbehaving store can be rolled
/// back, but seeing them in production means the store implementation
/// is broken, not the operation payload.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum ApplyError {
    /// A required coin does not exist. During validation this is an
    /// ordinary rejection (the user named a coin id that is not live);
    /// during fold it is a [`crate::Batch`] contract violation (the slot
    /// disappeared between validation and fold without a kernel write).
    MissingCoin {
        /// Missing coin id.
        id: CoinId,
    },

    /// A coin changed between validation and fold. Indicates a
    /// [`crate::Batch`] contract violation — the kernel does not write to
    /// a slot between reading it and folding the corresponding effect,
    /// so any divergence is the store's fault.
    CoinChanged {
        /// Changed coin id.
        id: CoinId,
    },

    /// A required edge does not exist. Same dual interpretation as
    /// [`Self::MissingCoin`]: validation = user error, fold = store bug.
    MissingEdge {
        /// Missing edge id.
        id: EdgeId,
    },

    /// An edge changed between validation and fold. Same interpretation
    /// as [`Self::CoinChanged`]: a [`crate::Batch`] contract violation.
    EdgeChanged {
        /// Changed edge id.
        id: EdgeId,
    },

    /// A required registry chunk does not exist. Same dual
    /// interpretation as [`Self::MissingCoin`]: validation = the named
    /// registry value is not live, fold = store bug.
    MissingRegistryChunk {
        /// Missing chunk id.
        id: RegistryChunkId,
    },

    /// A registry chunk changed between validation and fold. Same
    /// interpretation as [`Self::CoinChanged`]: a [`crate::Batch`]
    /// contract violation.
    RegistryChunkChanged {
        /// Changed chunk id.
        id: RegistryChunkId,
    },

    /// An output id is already occupied.
    OutputExists {
        /// Occupied output coin id.
        id: CoinId,
    },

    /// An output edge id is already occupied.
    EdgeExists {
        /// Occupied output edge id.
        id: EdgeId,
    },

    /// An operation attempts to consume the same input twice.
    DuplicateInput {
        /// Duplicated input coin id.
        id: CoinId,
    },

    /// The requested funding cannot open an edge.
    InvalidOpen {
        /// Edge requested for open.
        output: EdgeId,
        /// Specific reason the open was rejected.
        reason: InvalidOpenReason,
    },

    /// An edge cannot close into the requested payouts.
    InvalidClose {
        /// Edge requested for close.
        input: EdgeId,
        /// Specific reason the close was rejected.
        reason: InvalidCloseReason,
    },

    /// A close proof is unsupported or does not match the edge being closed.
    InvalidProof {
        /// Edge requested for close.
        input: EdgeId,
        /// Specific reason the proof was rejected.
        reason: InvalidProofReason,
    },

    /// A move does not advance the edge it names.
    InvalidMove {
        /// Edge the move addresses.
        input: EdgeId,
        /// Specific reason the move was rejected.
        reason: InvalidMoveReason,
    },

    /// An owner's reshape is not admissible.
    InvalidReshape {
        /// Specific reason the reshape was rejected.
        reason: InvalidReshapeReason,
    },

    /// The backing store rejected a coin insertion.
    CoinInsertRejected {
        /// Coin id that could not be inserted.
        id: CoinId,
        /// Reason the store rejected the insertion.
        reason: InsertError,
    },

    /// The backing store rejected an edge insertion.
    EdgeInsertRejected {
        /// Edge id that could not be inserted.
        id: EdgeId,
        /// Reason the store rejected the insertion.
        reason: InsertError,
    },

    /// The backing store rejected a registry chunk insertion.
    RegistryChunkInsertRejected {
        /// Chunk id that could not be inserted.
        id: RegistryChunkId,
        /// Reason the store rejected the insertion.
        reason: InsertError,
    },
}

/// Specific reason an [`ApplyError::InvalidOpen`] was raised.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum InvalidOpenReason {
    /// `context.fee(open.cost())` overflowed.
    FeeOverflow,
    /// `context.fee(open.reserve_cost())` overflowed.
    ReserveOverflow,
    /// Sum of funding coin values overflowed `u64`.
    FundingOverflow,
    /// Sum of funding coin values is less than open fee + lifetime fee +
    /// locked reserve.
    FundingInsufficient,
    /// The committed timeout height is not strictly after the open block.
    TimeoutNotFuture,
    /// `context.fees().lifetime() * paid_lifetime_blocks` overflowed.
    LifetimeFeeOverflow,
    /// Sum of deterministic payouts committed by the open terms overflowed.
    TermsPayoutOverflow,
    /// Deterministic timeout payouts committed by the open terms do not equal
    /// edge principal plus timeout reserve surplus under the open-time close
    /// fee schedule.
    TermsValueMismatch,
    /// A funding coin has a different owner than its committed slot.
    FundingUnauthorized,
    /// A signer-authorized party spends a coin not delegated to that
    /// signer. A delegate reaches exactly the coins its owner delegated
    /// to it, and no others of the same owner.
    FundingNotDelegated,
    /// A signer-authorized party commits a payout delegate other than
    /// itself or none. A delegate may keep its earnings spendable by
    /// itself, but may never hand them to another key.
    PayoutDelegationMismatch,
    /// An unfunded side commits a payout delegation.
    UnfundedPayoutDelegation,
    /// An input is outside the owner-approved deposit limits or destination.
    DepositScopeMismatch,
    /// The funding coins under a signer do not share their full delegation.
    MixedDelegation,
    /// A basic open carries a signer-authorized party. A basic edge
    /// pays its committed timeout outputs with no signature at all, so a
    /// delegate that could open one could park its owner's coins until a
    /// height of its choosing with no exit for the owner; only the work
    /// profiles, whose every shape leaves the owner a bounded exit, admit
    /// a delegate.
    BasicAuthNotOwner,
    /// A committed timeout payout lands somewhere other than exactly one
    /// of the two parties' committed destinations.
    TimeoutPayoutNotCommitted,
    /// One of the open signatures was rejected by the configured
    /// `SigVerifier`. Both parties must sign the canonical open
    /// hash for the produced edge.
    BadSignature,
    /// An invalid margin, window, lifetime or evidence-coverage bound.
    ChannelTiming,
    /// The committed cap, deposit, job price or route is invalid.
    ChannelPolicy,
    /// A party's actual contribution differs from its exact obligation.
    ChannelFunding,
}

/// Why a present pending-close registry slot is not a readable record.
///
/// Every variant is an invalid transaction, never absence. A close that
/// read a corrupted record as "no contest is live" would hand a fresh
/// start to whoever corrupted it.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum RecordFault {
    /// The stored chunk is not a whole single-chunk pending record: wrong
    /// namespace, wrong record kind, wrong chunk count or index, or a
    /// value length that is not this record's width.
    Shape,
    /// The chunk's bytes are not a canonical pending record.
    Body,
    /// The record names a different payment edge than the slot it was
    /// read from.
    Edge,
}

/// Specific reason an [`ApplyError::InvalidMove`] was raised.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum InvalidMoveReason {
    /// The revealed terms do not commit the edge the move names.
    TermsMismatch,
    /// The edge does not use bilateral channel terms.
    NotAChannel,
    /// The signed interval is invalid or does not cover this block.
    OutsideValidityWindow,
    /// A first record already exists.
    RecordExists,
    /// A record is required.
    NoRecord,
    /// The statement addresses a different contest.
    StartIdMismatch,
    /// The side spoke or its deadline passed.
    TurnClosed,
    /// The certificate names another lane, edge or policy.
    CertificateNotBound,
    /// The new certificate cannot raise the floor.
    CertificateNotIncreasing,
    /// A stated debt exceeds its lane cap.
    CertificateOverCapacity,
    /// The opener claimed an own debt above its cap.
    ClaimOverCap,
    /// A first record would imply an unrepresentable deadline.
    DeadlineOverflow,
    /// The move witness is invalid.
    BadSignature,
    /// The payer did not authorize the certificate.
    BadCertificateSignature,
    /// The channel horizon has not been reached.
    HorizonNotReached,
    /// The worker already has a recorded violation.
    AlreadySlashed,
    /// The owner already exited.
    AlreadyExited,
    /// The worker, anchor, deadlines or price fall outside coverage.
    UncoveredJob,
    /// The signed evidence does not establish a violation.
    InvalidViolation,
    /// The registry contains an invalid record.
    InvalidRecord {
        /// Record parsing failure.
        fault: RecordFault,
    },
}

/// Specific reason an [`ApplyError::InvalidClose`] was raised.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum InvalidCloseReason {
    /// Sum of payout values overflowed `u64`.
    PayoutOverflow,
    /// The edge's open-time reserve does not cover this close path's
    /// open-time committed fee. Edges opened by this kernel reserve the
    /// worst-case close path, so this indicates corrupted preloaded state or
    /// an incompatible future cost rule rather than current fee repricing.
    ReserveTooSmall,
    /// Sum of payout values does not equal principal plus reserve surplus for
    /// the selected close path.
    ValueMismatch,
    /// The close kind is not in the edge's committed [`crate::CloseKindSet`].
    /// Checked before verifying any close signatures.
    KindForbidden,
}

/// Specific reason an [`ApplyError::InvalidProof`] was raised.
///
/// `BadSignature` comes from the wired [`crate::SigVerifier`];
/// every other variant comes from one of the kernel's own inline
/// structural checks.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum InvalidProofReason {
    /// The signed job and result records do not establish a violation on this channel.
    InvalidViolation,
    /// The proof's terms commitment does not match the edge's `TermsHash`.
    TermsMismatch,
    /// A signature on the close payload was rejected.
    BadSignature,
    /// A pre-expiry close proof (`Mutual`) was submitted at or after
    /// the committed timeout height.
    ProofExpired,
    /// A `Proof::Timeout` was submitted before the committed timeout height.
    TimeoutNotReached,
    /// A `Proof::Timeout` carries payouts that do not equal
    /// `Terms::timeout_outputs`, or paid outputs differ from the signed or contested settlement.
    PayoutMismatch,
    /// A mutual close pays somewhere other than exactly one of the two
    /// committed destinations, with the delegate stripped when either
    /// party signed as its owner.
    PayoutNotCommitted,
    /// An adjudicated close names an edge with no live contest. The
    /// contest *is* the proof, so its absence leaves nothing adjudicated.
    NoRecord,
    /// The pending slot holds something that is not this edge's record.
    InvalidRecord {
        /// How the stored value failed to be a record.
        fault: RecordFault,
    },
    /// The turns or the evidence period have not matured.
    ContestImmature,
    /// The record facts differ from the signed commitment.
    ContestMismatch,
    /// The signed close has expired or has excessive validity.
    OutsideValidityWindow,
    /// A proposed lane lies below the recorded floor or above its cap.
    LaneOutOfRange,
    /// The per-side settlement does not fit the funded value or output bounds.
    PayoutOverCapacity,
}

/// Specific reason [`ApplyError::InvalidReshape`] refused a reshape.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum InvalidReshapeReason {
    /// Reshape outputs must carry positive value.
    ZeroOutput,
    /// A transfer to another owner cannot choose that owner's delegate.
    ForeignDelegation,
    /// The reshape consumes no coin, so there is no owner to authorize it.
    NoInputs,
    /// The inputs are not all owned by one key.
    OwnerMismatch,
    /// The input or output values overflowed when summed.
    ValueOverflow,
    /// The outputs do not carry exactly the value the inputs held.
    ValueMismatch,
    /// The owner's authorization did not verify over the reshape's
    /// payload hash.
    BadSignature,
}
