//! Durable state for one paid channel.
//!
//! Records are committed before signed artifacts leave the endpoint (flushed
//! in power mode). Replay
//! checks every transition at its recorded cursor height, preserving per-job
//! credit limits and terminal outcomes across restart.

use crate::model::setup::{Settlement, SettlementEvidence};
use hellas_kernel::Cursor;
use hex::encode as hex;
use std::collections::{BTreeMap, BTreeSet};

use hellas_kernel::{
    ChannelAction, ChannelRecord as Contest, Decode, Encode, LaneCert, Move, NetworkId, Side, Sig,
    SigVerifier, SignedWorkResult, Validity, WorkViolation,
};
use hellas_xet::XetFileHasher;

use crate::model::work::{
    CreditLedger, PaidChannel, PaidWorkError, PaymentBindingV1, PrivateRecord as _,
    WorkAuthorization, WorkResult, WorkResultOutcome, decode_transcript, payment_binding_digest,
    result_digest, signing_hash, work_id,
};
use crate::work_store::journal::{
    Journal, JournalError, JournalId, JournalKind, MAX_CHECKPOINT_BYTES, Role,
};
use crate::work_store::setup::SetupOrigin;
use crate::work_store::{
    Applied, WorkStoreError, put_bytes, put_option, put_u64, take_bytes, take_option,
};
use hellas_auth::Digest;
use hellas_rpc::ContentRef;
use hellas_rpc::protocol::invocation::PreparedInvocation;
use hellas_rpc::protocol::invocation::fetch::{FetchProduct, FetchSelection};

mod book;
pub mod funding;
pub use book::JobBook;
use funding::{Clock, ClockReading};
pub use funding::{FinalizedHeight, Funding, PaymentFunding};

mod codec;
mod content;
pub mod purchase;
mod state;
mod store;

pub use store::ChannelStore;

#[derive(Clone, Copy)]
pub(crate) struct UploadState {
    pub(crate) exporter: [u8; 32],
    pub(crate) generation: u64,
    pub(crate) active: bool,
    pub(crate) refused: bool,
}

/// Domain of a channel journal's key.
const CHANNEL_KEY: &[u8] = b"hellas.work.channel-journal-key.v1";

/// Why a channel record is not one this state may hold.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChannelStateError {
    #[error("the consumed channel lacks a verified close")]
    MissingSettlement,
    /// A private-record rule refused the record's own contents.
    #[error(transparent)]
    Record(#[from] PaidWorkError),
    /// A carried signature is not the named party's over this record's
    /// digest.
    #[error("the {slot} signature is not {party}'s over this record")]
    BadSignature {
        /// Which signature failed.
        slot: &'static str,
        /// Party whose key it was checked against.
        party: &'static str,
    },
    /// A step was recorded from a state that cannot take it.
    #[error("{step} cannot be recorded while the job is {phase}")]
    WrongPhase {
        /// Step that was attempted.
        step: &'static str,
        /// Phase the job is in, or `none`.
        phase: &'static str,
    },
    /// A step belongs to the other role.
    #[error("{step} is a {expected} step, and this journal is not one")]
    WrongRole {
        /// Step that was attempted.
        step: &'static str,
        /// Role that may take it.
        expected: &'static str,
    },
    /// A record named another channel, another job, or another entry
    /// than the one this state holds.
    #[error("the record's {field} is not this channel's")]
    WrongChannel {
        /// Which field disagreed.
        field: &'static str,
    },
    /// A proposal nonce at or below the payer's high-water mark. Nonces
    /// on a channel only move forward, so this nonce can never be accepted.
    #[error("proposal nonce {nonce} is not above the high-water mark {high_water}")]
    StaleNonce {
        /// Nonce the proposal carried.
        nonce: u64,
        /// Highest nonce this channel has taken from the payer.
        high_water: u64,
    },
    /// The named job has reached its permanent terminal and cannot take
    /// this step. Other jobs on the channel have independent lifecycles.
    #[error("{step} is refused: this channel's one job is {outcome}")]
    Terminated {
        /// Step that was attempted.
        step: &'static str,
        /// The terminal the job already reached.
        outcome: &'static str,
    },
    /// A credit limit or the funded capacity would have been exceeded.
    #[error("{ledger} limit: {used} used plus {reserved} reserved plus {price} exceeds {limit}")]
    OverCredit {
        /// Which limit.
        ledger: &'static str,
        /// Already spent against it: capacity credited to payments, or
        /// compute and delivery lost to unpaid jobs.
        used: u64,
        /// Reserved against the open jobs.
        reserved: u64,
        /// Price this job would add.
        price: u64,
        /// Limit the channel policy fixes.
        limit: u64,
    },
    /// A result arrived for an invocation this process did not make and
    /// cannot know the outcome of.
    #[error("the job's invocation is indeterminate after a restart; a result now would be a guess")]
    Indeterminate,
    /// A provider co-signature was applied after its authorization's
    /// acceptance deadline.
    #[error("a job accepted at {now} is past the acceptance deadline {deadline}")]
    AcceptanceLate {
        /// Typed clock reading consumed by the durable apply.
        now: ClockReading,
        /// Deadline the authorization carries.
        deadline: ClockReading,
    },
    /// Backend dispatch was durably applied after the terminal deadline.
    #[error("a job dispatched at {now} is past the terminal deadline {deadline}")]
    DispatchLate {
        /// Typed clock reading consumed by the durable apply.
        now: ClockReading,
        /// Deadline the authorization carries.
        deadline: ClockReading,
    },
    /// A result reached the client after the height it was owed by.
    ///
    /// Late plaintext earns nothing: the provider signed a terminal
    /// deadline, and a client that recorded a receipt past it would be
    /// building the evidence for a payment the same deadline refuses.
    #[error(
        "a result received at finalized height {height} is past the terminal deadline {deadline}"
    )]
    ReceiptLate {
        /// Finalized height the client had processed through.
        height: u64,
        /// Deadline the authorization carries.
        deadline: u64,
    },
    /// A client signed a payment after the height it owed it by.
    ///
    /// Past that height the provider may end this job as expired and
    /// charge its price to this client's loss ledger. A certificate
    /// signed afterwards is executable money whatever the journal
    /// later says, while nothing takes the loss back — so the client
    /// would have paid for one job twice.
    #[error(
        "a payment signed at finalized height {height} is past the payment deadline {deadline}"
    )]
    PaymentLate {
        /// Finalized height the client had processed through.
        height: u64,
        /// Deadline the authorization carries.
        deadline: u64,
    },
    /// A read older than the one this journal already holds. Absence at
    /// an older root says nothing about the chain now.
    #[error("a read at height {actual} is behind the cursor at {held}")]
    CursorBehind {
        /// Height already recorded.
        held: u64,
        /// Height the read carried.
        actual: u64,
    },
    /// Another block at the height the cursor already holds.
    #[error("the block at height {height} is not the cursor's block")]
    CursorNotContiguous {
        /// Height the record carried.
        height: u64,
    },
    /// A step needs a channel whose payment close has not begun.
    #[error("{step} is refused: this channel's payment close has begun")]
    Closing {
        /// Step that was attempted.
        step: &'static str,
    },
    /// The same step was recorded twice with different contents.
    #[error("{what} was already recorded with different contents")]
    Conflict {
        /// What repeated.
        what: &'static str,
    },
    /// A record's bytes were not canonical.
    #[error("channel record is not canonical")]
    Malformed,
}

/// How far one job has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobPhase {
    /// The client's signature exists; the provider's does not.
    HalfSigned,
    /// Both signatures exist. Nothing has been invoked.
    Accepted,
    /// The backend may have been invoked. Provider-only.
    Running,
    /// Live output may leave; delivery credit is reserved before terminal.
    Streaming,
    /// A signed terminal result exists.
    Ready,
    /// The client authenticated the provider's result and declared stop rule.
    /// Client-only.
    Verified,
    /// The plaintext has left the provider. Provider-only.
    Delivered,
}

impl core::fmt::Display for JobPhase {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

impl JobPhase {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::HalfSigned => "half-signed",
            Self::Accepted => "accepted",
            Self::Running => "running",
            Self::Streaming => "streaming",
            Self::Ready => "ready",
            Self::Verified => "verified",
            Self::Delivered => "delivered",
        }
    }

    /// Whether reaching this phase means plaintext left the provider.
    const fn delivered(self) -> bool {
        matches!(self, Self::Delivered | Self::Streaming)
    }

    pub const fn code(self) -> u8 {
        match self {
            Self::HalfSigned => 0,
            Self::Accepted => 1,
            Self::Running => 2,
            Self::Ready => 3,
            Self::Verified => 4,
            Self::Delivered => 5,
            Self::Streaming => 6,
        }
    }

    pub const fn from_code(code: u8) -> Result<Self, ChannelStateError> {
        match code {
            0 => Ok(Self::HalfSigned),
            1 => Ok(Self::Accepted),
            2 => Ok(Self::Running),
            3 => Ok(Self::Ready),
            4 => Ok(Self::Verified),
            5 => Ok(Self::Delivered),
            6 => Ok(Self::Streaming),
            _ => Err(ChannelStateError::Malformed),
        }
    }

    /// Which role a job in this phase belongs to, when only one may hold
    /// it.
    const fn only_role(self) -> Option<Role> {
        match self {
            Self::Running | Self::Streaming | Self::Delivered => Some(Role::Provider),
            Self::Verified => Some(Role::Client),
            _ => None,
        }
    }
}

/// A [`JobPhase`], holding the provider's signatures a job in that phase has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobStage<F: Funding = PaymentFunding> {
    HalfSigned,
    Accepted(F::Signature),
    Running(F::Signature),
    Streaming(F::Signature),
    Ready(JobAnswer<F>),
    Verified(JobAnswer<F>),
    Delivered(JobAnswer<F>),
}

/// The provider's consent to a job and the signed result that answered it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobAnswer<F: Funding = PaymentFunding> {
    pub provider_signature: F::Signature,
    pub result: Box<(F::Result, F::Signature)>,
}

impl<F: Funding> JobStage<F> {
    /// The stage a stored job was at. `None` when its signatures are not the
    /// ones its phase needs.
    pub fn stored(
        phase: JobPhase,
        provider_signature: Option<F::Signature>,
        result: Option<(F::Result, F::Signature)>,
    ) -> Option<Self> {
        let Some(consent) = provider_signature else {
            return (phase == JobPhase::HalfSigned && result.is_none()).then_some(Self::HalfSigned);
        };
        let answer = result.map(|result| JobAnswer {
            provider_signature: consent,
            result: Box::new(result),
        });
        match (phase, answer) {
            (JobPhase::Accepted, None) => Some(Self::Accepted(consent)),
            (JobPhase::Running, None) => Some(Self::Running(consent)),
            (JobPhase::Streaming, None) => Some(Self::Streaming(consent)),
            (JobPhase::Ready, Some(answer)) => Some(Self::Ready(answer)),
            (JobPhase::Verified, Some(answer)) => Some(Self::Verified(answer)),
            (JobPhase::Delivered, Some(answer)) => Some(Self::Delivered(answer)),
            _ => None,
        }
    }

    const fn phase(&self) -> JobPhase {
        match self {
            Self::HalfSigned => JobPhase::HalfSigned,
            Self::Accepted(_) => JobPhase::Accepted,
            Self::Running(_) => JobPhase::Running,
            Self::Streaming(_) => JobPhase::Streaming,
            Self::Ready(_) => JobPhase::Ready,
            Self::Verified(_) => JobPhase::Verified,
            Self::Delivered(_) => JobPhase::Delivered,
        }
    }

    const fn answer(&self) -> Option<&JobAnswer<F>> {
        match self {
            Self::Ready(answer) | Self::Verified(answer) | Self::Delivered(answer) => Some(answer),
            _ => None,
        }
    }
}

/// The portion of one signed receipt paid by the finalized closing lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptSettlement {
    Paid {
        amount: u64,
    },
    SettledShort {
        paid: u64,
        shortfall: u64,
    },
    /// The edge closed but no source retains its Close, so the closing lane
    /// is unknown. Whatever the Close paid is on chain.
    Unverifiable,
}

/// How one job ended, permanently.
///
/// Only [`Self::Certified`] records payment. The other outcomes end the
/// job without payment; they do not end the channel's other jobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TerminalOutcome {
    /// The client's certificate paid for the job. These are the exact
    /// bytes a recovered endpoint re-sends: the job is closed, so this is
    /// the remaining copy of what was agreed while this receipt is retained.
    Certified {
        /// Final disposition once the edge has closed.
        settlement: Option<ReceiptSettlement>,
        /// The provider receipt keeps success independently checkable after rotation.
        signed_result: Box<(WorkResult, Sig)>,
        /// The scalar consensus will settle.
        certificate: LaneCert,
        /// The private evidence of what it bought.
        ///
        /// Boxed because it is the widest field any of these five
        /// variants carries, and a terminal is one value with five
        /// shapes: the four unpaid endings would otherwise each be as
        /// large as the paid one.
        binding: Box<PaymentBindingV1>,
        /// The client's signature over the binding's digest.
        binding_signature: Sig,
        /// The client's signature over the kernel's earned digest.
        certificate_signature: Sig,
    },
    /// The client rejected the signed result. The job is over and unpayable;
    /// these digests identify its result and rejection evidence.
    Rejected {
        /// The digest the provider signed.
        result_digest: Digest,
        /// The digest of the client's rejection evidence.
        evidence_digest: Digest,
    },
    /// The job can no longer be paid for, at this finalized height:
    /// either a deadline passed with it unfinished or unpaid, or a close
    /// on the edge cut it off before one did — a contest or a
    /// settlement admits no payment after it, however much room the
    /// deadline still had.
    Expired {
        /// Deadline the authorization carried — the one that passed, or
        /// the payment deadline the cut-off job could no longer meet.
        deadline: u64,
        /// Finalized height the cursor held when the job expired.
        height: u64,
        /// That block's payload digest.
        payload: [u8; 32],
    },
    /// A payable result was released in time, and a timely observation
    /// passed its payment deadline unpaid. The worker can observe local
    /// release even if the payer disconnected before receiving the terminal.
    ReleasedUnpaid {
        payer: Side,
        /// The live channel observation that crossed the deadline.
        height: u64,
        /// That block's payload digest.
        payload: [u8; 32],
        /// The unpaid price, charged against the channel's credit.
        price: u64,
    },
    /// Execution or validation failed, with the backend's code.
    Failed {
        /// A code naming the failure.
        code: u32,
    },
    /// The process crashed between invocation and terminal persistence,
    /// and no local state can say what the invocation did. Recording this
    /// is an operator's decision, never an automatic one.
    Indeterminate,
}

impl TerminalOutcome {
    /// A one-word name for this terminal, for a refusal message.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Certified { .. } => "certified",
            Self::Rejected { .. } => "rejected",
            Self::Expired { .. } => "expired",
            Self::ReleasedUnpaid { .. } => "released unpaid",
            Self::Failed { .. } => "failed",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// The retained terminal for one work ID.
///
/// Replays and retries consult this record to avoid completing or paying
/// the same job twice. The channel retains recent terminals and its outstanding close evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobTerminal<F: Funding = PaymentFunding> {
    /// The job that ended.
    pub work_id: Digest,
    /// The phase it had reached when it ended.
    pub phase: JobPhase,
    /// Signed proposal evidence retained by the funding journal.
    pub proposal: F::ProposalEvidence,
    /// How it ended.
    pub outcome: F::Terminal,
}

mod outcome_code {
    pub(super) const CERTIFIED: u8 = 0;
    pub(super) const REJECTED: u8 = 1;
    pub(super) const EXPIRED: u8 = 2;
    pub(super) const FAILED: u8 = 3;
    pub(super) const INDETERMINATE: u8 = 4;
    pub(super) const RELEASED_UNPAID: u8 = 5;
    pub(super) const SETTLED_PAID: u8 = 6;
    pub(super) const SETTLED_SHORT: u8 = 7;
    pub(super) const SETTLED_UNVERIFIABLE: u8 = 8;
}

/// One durable step of a channel's life.
#[derive(Clone, Debug, PartialEq, Eq)]
// These short-lived canonical append records keep their fixed-width fields inline.
#[allow(clippy::large_enum_variant)]
pub enum ChannelRecord {
    /// Client-side exchange state, committed before a retry leaves or a known
    /// refusal permits another nonce. This never releases funding obligations.
    ProposalExchange {
        /// Retained half-signed proposal whose exchange is being recorded.
        work_id: Digest,
        /// True before sending; false after receiving a well-formed refusal.
        pending: bool,
    },
    /// The channel's state was read by proof at this certified block.
    ///
    /// The cursor moves forward to it, and it need not be the next
    /// block: what happened in between is not replayed, it is what this
    /// state already shows. The edge either still stands or it does not,
    /// and the pending-close slot holds the contest consensus itself is
    /// deciding — the records that read it implies (`EdgeConsumed`,
    /// expired jobs) are committed before this one.
    Anchored {
        /// Certified height the state was read at.
        height: u64,
        /// That block's payload digest.
        payload: [u8; 32],
        /// Whether that block's certified timestamp was recent when the read
        /// was applied. Only a recent advance banks retained receipts, and
        /// replay keeps the decision made at the time.
        recent: bool,
        /// The edge's pending-close slot at that block.
        pending: Option<Contest>,
    },
    /// The client's signed authorization, and the inputs it commits to.
    ///
    /// The prepared bundle rides here because the quote it came from is
    /// transient: a provider that accepted a job and then restarted must
    /// still be able to execute exactly the job it accepted, and an
    /// authorization carries only the digest of those inputs.
    JobProposed {
        selection: Option<FetchSelection>,
        /// The body both parties sign.
        authorization: WorkAuthorization,
        /// The client's signature over its `work_id`.
        client_signature: Sig,
        /// The canonical prepared-input bundle the authorization's
        /// `prepared_input_digest` commits to.
        prepared_input: bytes::Bytes,
        /// Locally staged retained tree, journaled before its pin is published.
        retained_tree: Option<ContentRef>,
    },
    /// The provider's co-signature over the same `work_id`.
    JobAccepted {
        /// Job whose authorization is being co-signed.
        work_id: Digest,
        /// The provider's signature.
        provider_signature: Sig,
        /// Locally staged retained tree, journaled before its pin is published.
        retained_tree: Option<ContentRef>,
    },
    /// The provider is about to invoke the backend.
    JobRunning {
        /// Job whose invocation is beginning.
        work_id: Digest,
    },
    /// The provider's signed terminal result, and the signed events it
    /// summarises.
    ///
    /// Live validation authenticates the complete transcript before persisting
    /// its reference. Journals store only metadata; retained content survives
    /// restart in the content store and ephemeral content remains in RAM.
    JobResult {
        /// Job the result belongs to.
        work_id: Digest,
        /// The result body.
        result: WorkResult,
        /// The provider's signature over its digest.
        provider_signature: Sig,
        /// The transcript the result was derived from.
        transcript: bytes::Bytes,
        /// Locally staged retained tree, journaled before its pin is published.
        retained_tree: Option<ContentRef>,
    },
    /// The provider is about to release the plaintext.
    PlaintextReleased {
        /// Job whose plaintext is being released.
        work_id: Digest,
    },
    /// The client authenticated this job's result and its declared stop rule.
    /// This durable record is required before signing a payment.
    ResultVerified {
        /// Job whose result the client authenticated.
        work_id: Digest,
    },
    /// One authenticated signed result seen on a staked channel.
    ResultWitnessed {
        /// The canonical result and the provider's signature.
        signed: SignedWorkResult,
    },
    /// The named job reaches its permanent terminal.
    ///
    /// A certified outcome stores the payment and completion together in
    /// one journal record. The prior phase is read from the named job.
    JobTerminated {
        /// Job reaching this terminal.
        work_id: Digest,
        /// How the job ended.
        outcome: TerminalOutcome,
    },
    /// The incoming signed certificate was recorded while this observer was stale.
    /// Only a later finalized advance can promote it to the banked ledger.
    ReceiptRetained {
        work_id: Digest,
        outcome: TerminalOutcome,
    },
    /// This endpoint has signed a close start, and these are its exact
    /// bytes.
    ///
    /// Written before the signature leaves the process, like every
    /// other signature here — and it is the cutoff for as long as those
    /// bytes could still reach a block. While they could, the channel
    /// admits no new job and credits no new certificate, because a
    /// close that left out a certificate it was still admitting would
    /// be a close below what was earned. Once the window has passed
    /// with no contest on this disk, the signature can reach nothing
    /// and holds nothing shut; see [`Channel::is_closing`].
    CloseIntent {
        validity: Validity,
    },
    AgreedConsent {
        consent: Box<crate::work_close::AgreedConsent>,
    },
    ClosePrepared {
        start: Box<Move>,
    },
    CloseResponded {
        answer: Box<Move>,
    },
    /// The finalized Close that consumed the edge: its lanes and payouts.
    SettlementVerified(Box<SettlementEvidence>),
    /// The edge closed, but every source has pruned the blocks that hold
    /// its Close. The channel ends without lane evidence.
    SettlementUnverifiable,
    /// The first read that found the edge consumed. The journal's last
    /// live read, applied before it, bounds the search for the Close.
    EdgeConsumed {
        /// Height of the first read that found the edge consumed.
        height: u64,
        /// That block's payload digest.
        payload: [u8; 32],
    },
}

mod tag {
    pub(super) const PROPOSAL_EXCHANGE: u8 = 12;
    pub(super) const ANCHORED: u8 = 0;
    pub(super) const PROPOSED: u8 = 18;
    pub(super) const ACCEPTED: u8 = 2;
    pub(super) const RUNNING: u8 = 3;
    pub(super) const RESULT: u8 = 4;
    pub(super) const PLAINTEXT: u8 = 5;
    pub(super) const VERIFIED: u8 = 6;
    pub(super) const TERMINATED: u8 = 7;
    pub(super) const RECEIPT_RETAINED: u8 = 15;
    pub(super) const SETTLEMENT_VERIFIED: u8 = 16;
    pub(super) const SETTLEMENT_UNVERIFIABLE: u8 = 17;
    pub(super) const CLOSE_PREPARED: u8 = 8;
    pub(super) const CLOSE_INTENT: u8 = 9;
    pub(super) const EDGE_CONSUMED: u8 = 10;
    pub(super) const CLOSE_RESPONDED: u8 = 11;
    pub(super) const AGREED_CONSENT: u8 = 14;
    pub(super) const RESULT_WITNESSED: u8 = 13;
}

/// What one job can still add to a checkpoint after it is proposed.
///
/// The result the provider will sign, the signature over it, and the
/// certified terminal that pays for it — all fixed-width. The transcript
/// is deliberately not in here: it is the one variable-width thing a
/// proposal cannot know, and it is charged where it is known, at
/// [`ChannelRecord::JobResult`], which is still ahead of the provider's
/// own signature leaving the process. A terminal carries forward the active
/// job's authorization and payer signature and derives the work ID from them.
const JOB_TAIL_BYTES: usize = 2 * (WorkResult::ENCODED_SIZE + Sig::LENGTH)
    + PaymentBindingV1::ENCODED_SIZE
    + LaneCert::MAX_ENCODED_SIZE
    + 4 * Sig::LENGTH
    + 64
    + 33
    + 2 * std::mem::size_of::<[u8; 32]>()
    + std::mem::size_of::<u64>()
    + <SignedWorkResult as hellas_kernel::Encode>::MAX_ENCODED_SIZE
    + <WorkViolation as hellas_kernel::Encode>::MAX_ENCODED_SIZE
    + 32;

/// One active job on a channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobState<F: Funding = PaymentFunding> {
    pub authorization: F::Authorization,
    pub work_id: Digest,
    pub selection: Option<FetchSelection>,
    pub prepared_input: bytes::Bytes,
    pub client_signature: F::Signature,
    pub stage: JobStage<F>,
    pub transcript: bytes::Bytes,
}

impl<F: Funding> JobState<F> {
    /// A job the client has signed and the provider has not.
    pub fn proposed(
        authorization: F::Authorization,
        work_id: Digest,
        selection: Option<FetchSelection>,
        client_signature: F::Signature,
    ) -> Self {
        Self {
            authorization,
            work_id,
            selection,
            prepared_input: bytes::Bytes::new(),
            client_signature,
            stage: JobStage::HalfSigned,
            transcript: bytes::Bytes::new(),
        }
    }

    const fn wrong_phase(&self, step: &'static str) -> ChannelStateError {
        ChannelStateError::WrongPhase {
            step,
            phase: self.phase().name(),
        }
    }

    /// Returns the authorization both parties sign.
    #[must_use]
    pub const fn authorization(&self) -> &F::Authorization {
        &self.authorization
    }

    /// Returns the job's `work_id`.
    #[must_use]
    pub const fn work_id(&self) -> Digest {
        self.work_id
    }

    /// Returns the prepared-input bundle this job executes from.
    /// A retained job's replayed cache may be empty until the endpoint or
    /// ChannelStore loads its retained content; the journal keeps its reference.
    ///
    /// Retained because the quote that carried it is transient. What
    /// makes it the right bundle is not that it was stored, but that it
    /// hashes to the digest inside the authorization both parties
    /// signed — which is checked before it is stored, and again on
    /// replay.
    #[must_use]
    pub fn prepared_input(&self) -> &[u8] {
        &self.prepared_input
    }

    /// Returns how far the job has got.
    #[must_use]
    pub const fn phase(&self) -> JobPhase {
        self.stage.phase()
    }

    /// Returns the client's signature over the `work_id`.
    #[must_use]
    pub const fn client_signature(&self) -> F::Signature {
        self.client_signature
    }

    /// Returns the provider's co-signature, once it exists.
    #[must_use]
    pub const fn provider_signature(&self) -> Option<F::Signature> {
        match &self.stage {
            JobStage::HalfSigned => None,
            JobStage::Accepted(signature)
            | JobStage::Running(signature)
            | JobStage::Streaming(signature) => Some(*signature),
            JobStage::Ready(answer) | JobStage::Verified(answer) | JobStage::Delivered(answer) => {
                Some(answer.provider_signature)
            }
        }
    }

    /// Returns the signed result, once it exists.
    #[must_use]
    pub fn result(&self) -> Option<&(F::Result, F::Signature)> {
        self.stage.answer().map(|answer| &*answer.result)
    }

    /// Returns the encoded transcript the result was derived from, or
    /// an empty slice before there is one.
    ///
    /// What makes these the right bytes is not that they were stored.
    /// The rule that pairs them with the result is applied when the
    /// record is committed and again when the journal is replayed —
    /// one function, run by both — so a journal that holds a transcript
    /// and a result that do not belong together is one that does not
    /// open.
    #[must_use]
    pub fn transcript(&self) -> &[u8] {
        &self.transcript
    }
}

/// One credited payment, exactly as its terminal recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaidCertificate {
    /// The job it paid for.
    ///
    /// Read off the [`JobTerminal`] this channel came to rest at. It is
    /// what lets a recovered endpoint answer "what did I pay for that
    /// work id" after the job itself has been closed by the payment.
    pub work_id: Digest,
    /// The scalar consensus will settle.
    pub certificate: LaneCert,
    /// The private evidence of what it bought.
    pub binding: PaymentBindingV1,
    /// The client's signature over the binding's digest.
    pub binding_signature: Sig,
    /// The client's signature over the kernel's earned digest.
    pub certificate_signature: Sig,
}

/// What one endpoint durably knows about one channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel<F: Funding = PaymentFunding> {
    pub funding: F::State,
    pub ledger: F::Ledger,
    pub side: F::Endpoint,
    pub book: JobBook<F>,
}

impl<F: Funding> Channel<F> {
    /// Shared lifecycle state, without funding-specific mutation authority.
    pub const fn job_book(&self) -> &JobBook<F> {
        &self.book
    }
}

/// Payment-only identity, finalized observation and close obligations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentState {
    channel: PaidChannel,
    // Rebuilt from the authenticated terminal archive when opening a checkpoint.
    highest_signed: [u64; 2],

    origin_height: u64,
    cursor: (u64, [u8; 32]),

    pending: Option<Contest>,
    // Retain the large no-alloc kernel witness behind the journal state's heap boundary.
    // The latest payment deadline of a locally authorized job that ended without a certificate.
    unpaid_through: u64,
    close_intent: Option<Validity>,
    agreed_consent: Option<Box<crate::work_close::AgreedConsent>>,
    close_prepared: Option<Box<Move>>,

    close_responded: Option<Box<Move>>,
    edge_consumed: Option<EdgeConsumed>,
    settlement: Option<Box<Settlement>>,
    retained_roots: BTreeMap<Digest, ContentRef>,
    pruned_losses: [u64; 2],
    result_witnesses: BTreeMap<Digest, SignedWorkResult>,
    violation: [Option<Box<WorkViolation>>; 2],
}

/// Authorization and consents held while a paid terminal can still be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchivedProposal {
    pub selection: Option<FetchSelection>,
    /// Determines the work ID, payer, price and retention deadlines.
    pub authorization: WorkAuthorization,
    payer_signature: Sig,
    worker_signature: Option<Sig>,
}

impl From<&JobState> for Box<ArchivedProposal> {
    fn from(job: &JobState) -> Self {
        Box::new(ArchivedProposal {
            authorization: job.authorization,
            selection: job.selection,
            payer_signature: job.client_signature,
            worker_signature: job.provider_signature(),
        })
    }
}

/// Where this channel's edge was first seen consumed, and what the journal
/// last read of it live.
///
/// The Close that consumed it is in a block above `live_height` and at or
/// below `height`, so recovering its lanes reads only the blocks this
/// journal did not observe. What the Close paid is in
/// [`Channel::settlement`] once recovered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdgeConsumed {
    /// Height of the first read that found the edge consumed.
    pub height: u64,
    /// That block's payload digest.
    pub payload: [u8; 32],
    /// Height of the last read that found the edge live.
    pub live_height: u64,
    /// Contest lanes at that read; zero when no contest was recorded.
    pub live_lanes: [u64; 2],
}
