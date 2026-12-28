//! Durable statements and settlement of both payment lanes.
mod agreed;
use crate::model::setup::ObservedChannel;
use crate::model::work::PaidChannel;
use crate::work::EndpointError;
use crate::work_store::decision::{self, Answer, CloseOutcome, StartAction};
use crate::work_store::{
    Channel, ChannelRecord, ChannelStateError, ChannelStore, EdgeConsumed, WorkStoreError,
};
pub(crate) use agreed::facts as agreed_facts;
pub use agreed::{AgreedConsent, agreed_close, prepare_agreed};
use hellas_kernel::{
    Authority, BlockHeight, ChannelAction, ChannelRecord as Contest, Edge, LaneCert, Move,
    PartyAuth, Proof, Secp256k1Signer, Secp256k1Verifier, Side, Sig, SigVerifier, SignedLane,
    StartId, Terms, Tx, Validity, concede_digest, contest_digest, raise_digest, settle,
    start_digest,
};
/// Why the chain could not be read or would not take a transaction.
#[derive(Clone, Debug, thiserror::Error)]
pub enum BlockSourceError {
    #[error("the chain source failed: {0}")]
    Failed(String),
}

impl BlockSourceError {
    /// Reports a source failure.
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self::Failed(reason.into())
    }
}

/// Where a close transaction is handed to consensus.
///
/// One method, and it is deliberately not a query: submitting says
/// nothing about inclusion, and an endpoint learns whether its start
/// landed from the state it reads, never from the answer to this. Both
/// endpoints need exactly this and neither needs a mempool.
pub trait TxSink {
    /// Hands one transaction to consensus.
    ///
    /// Submitting the same bytes twice is not an error here and must
    /// not be treated as one: the kernel admits at most one contest per
    /// edge, so a resubmission is the same close, not a second.
    fn submit(
        &self,
        tx: Tx,
    ) -> impl core::future::Future<Output = Result<hellas_rpc::SubmitTxOutcome, BlockSourceError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum CloseError {
    #[error("waiting for payer jobs to finish or pass their payment deadline")]
    Draining,
    #[error("the key cannot sign for this side")]
    UnauthorizedSigner,
    #[error("validity interval overflows after height {height}")]
    WindowOverflow { height: u64 },
    #[error("no contest at this block")]
    NoContest,
    #[error("the contest has not matured")]
    NotMature,
    #[error("this record cannot settle the channel")]
    Unpayable,
    #[error(transparent)]
    Store(#[from] WorkStoreError),
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
}

/// How far this channel's close has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseProgress {
    /// The edge has been consumed.
    Settled,
    /// A contest is finalized on this edge.
    Opened {
        /// The contest a response or a close must name.
        start_id: StartId,
    },
    /// A contested close was offered for inclusion.
    ContestedSubmitted {
        /// Contest whose verified state determined this close.
        start_id: StartId,
        /// What the node did with the final transaction.
        outcome: hellas_rpc::SubmitTxOutcome,
    },
    /// An expiry was offered for inclusion. Watch for the contest it opens.
    ExpirySubmitted {
        /// What the node did with the transaction.
        outcome: hellas_rpc::SubmitTxOutcome,
    },
    /// A retained start was handed to consensus at this height. It is
    /// not included until a block says so.
    Submitted {
        /// Last height the submitted signature can be included at.
        valid_through: u64,
        /// What the node did with the transaction.
        outcome: hellas_rpc::SubmitTxOutcome,
    },
    /// Nothing is retained that could still be included, and no contest
    /// opened. The channel is open again, and closing it needs a fresh
    /// signature.
    Nothing,
}

/// Why one certified read could not be applied, or its duty not served.
#[derive(Debug, thiserror::Error)]
pub enum CatchUpError {
    /// This channel already has a cursor driver; ordinary brief journal
    /// operations remain independent of that ownership.
    #[error("this channel already has a cursor driver")]
    Busy,
    /// The job a driver named is not the one this channel's journal
    /// holds, so this channel's cursor is not that driver's to advance.
    #[error("this channel's job is not the one the driver named")]
    OtherJob,
    /// The read or the transaction sink failed.
    #[error(transparent)]
    Source(#[from] BlockSourceError),
    /// A read was refused by the journal.
    #[error(transparent)]
    Store(#[from] WorkStoreError),
    /// The certified contest cannot be distributed by the funded edge.
    #[error(transparent)]
    Close(#[from] CloseError),
}

pub(crate) fn action(channel: &PaidChannel, action: ChannelAction) -> Move {
    Move {
        edge: channel.edge(),
        terms: Terms::channel(*channel.payment_terms()),
        action,
    }
}

fn signed_lane(pair: (LaneCert, Sig)) -> SignedLane {
    SignedLane {
        cert: pair.0,
        auth: PartyAuth::new(Authority::Signer, pair.1.into()),
    }
}

pub async fn prepare_start(
    store: &mut ChannelStore,
    signer: &Secp256k1Signer,
) -> Result<Move, CloseError> {
    store.check_authority()?;
    let state = store.state();
    let side = state.side();
    let authority = state
        .channel()
        .payment_terms()
        .parties
        .get(side)
        .authority_of(signer.party_key())
        .ok_or(CloseError::UnauthorizedSigner)?;
    let verifier = Secp256k1Verifier::new();
    let (intent, start_action) = decision::plan_start(state, &verifier)?;
    if let Some(record) = intent {
        store.commit(record, &verifier).await?;
    }
    let (validity, own, owed) = match start_action {
        StartAction::Retained(start) => return Ok(*start),
        StartAction::Draining => return Err(CloseError::Draining),
        StartAction::Sign {
            validity,
            own,
            owed,
        } => (validity, own, owed),
    };
    let ch = store.state().channel();
    let owed = owed.map(signed_lane);
    let digest = start_digest(
        ch.network(),
        ch.edge(),
        ch.payment_terms_hash(),
        side,
        own,
        owed.as_ref().map(|s| &s.cert),
        validity,
    );
    let start = action(
        ch,
        ChannelAction::Start {
            opener: side,
            own,
            owed,
            validity,
            auth: PartyAuth::new(authority, signer.sign(digest).into()),
        },
    );
    store
        .commit(
            ChannelRecord::ClosePrepared {
                start: Box::new(start.clone()),
            },
            &verifier,
        )
        .await?;
    Ok(start)
}

pub(crate) async fn answer(
    store: &mut ChannelStore,
    signer: &Secp256k1Signer,
    start_id: StartId,
) -> Result<Option<Tx>, WorkStoreError> {
    store.check_authority()?;
    let state = store.state();
    let Some(plan) = decision::plan_answer(state, start_id) else {
        return Ok(None);
    };
    let (side, ch) = (state.side(), state.channel());
    let (n, e, t) = (ch.network(), ch.edge(), ch.payment_terms_hash());
    let authority = ch
        .payment_terms()
        .parties
        .get(side)
        .authority_of(signer.party_key())
        .ok_or(ChannelStateError::Malformed)?;
    let signed = |h| PartyAuth::new(authority, signer.sign(h).into());
    let a = match plan {
        Answer::Raise(cert, sig) => {
            let auth = signed(raise_digest(n, e, t, start_id, side, &cert));
            ChannelAction::Raise {
                start_id,
                side,
                cert: signed_lane((cert, sig)),
                auth,
            }
        }
        Answer::Concede => ChannelAction::Concede {
            start_id,
            side,
            auth: signed(concede_digest(n, e, t, start_id, side)),
        },
    };
    let m = action(ch, a);
    store
        .commit(
            ChannelRecord::CloseResponded {
                answer: Box::new(m.clone()),
            },
            &Secp256k1Verifier::new(),
        )
        .await?;
    Ok(Some(Tx::move_action(m)))
}

pub fn contested_close(
    channel: &PaidChannel,
    edge: &Edge,
    record: &Contest,
    height: u64,
) -> Result<Tx, CloseError> {
    let now = BlockHeight::new(height);
    let terms = channel.payment_terms();
    if !record.can_settle(now, terms.timing) {
        return Err(CloseError::NotMature);
    }
    let commitment = contest_digest(
        channel.network(),
        channel.edge(),
        channel.payment_terms_hash(),
        Some(record),
        now,
        terms.timing.response,
    );
    let outputs = settle(terms, edge.values(), Some(record), now, record.lanes, None)
        .map_err(|_| CloseError::Unpayable)?;
    Ok(Tx::close(
        channel.edge(),
        Proof::Contested {
            terms: Terms::channel(*terms),
            contest: commitment,
        },
        outputs,
    ))
}

pub fn due_violation(state: &Channel, observed: &ObservedChannel<'_>, against: Side) -> Option<Tx> {
    let ch = state.channel();
    observed
        .payment
        .filter(|e| e.terms() == ch.payment_terms_hash())?;
    if ch.payment_terms().side[against.index()].penalty.violation == 0 {
        return None;
    }
    let evidence = state.violation(against)?;
    let anchor = evidence.authorization.anchor.height.get();
    if observed
        .record
        .is_some_and(|r| r.slashed[against.index()] || anchor >= r.start_height)
    {
        return None;
    }
    Some(Tx::move_action(action(
        ch,
        ChannelAction::Violate {
            against,
            evidence: *evidence,
        },
    )))
}

/// Freeze the channel at the first certified read that proves its edge absent.
/// Receipt outcomes are decided when the included Close has been recovered.
/// Returns where the Close is to be found.
pub async fn observe_absence<V: SigVerifier>(
    store: &mut ChannelStore,
    edge: hellas_kernel::EdgeId,
    read: &ObservedChannel<'_>,
    verifier: &V,
) -> Result<EdgeConsumed, WorkStoreError> {
    store.check_authority()?;
    let (records, consumed) = decision::observe_absence(store.state(), edge, read, verifier)?;
    store.commit_records(records, verifier).await?;
    Ok(consumed)
}

/// Applies one certified read, received at `now`.
pub async fn observe<V: SigVerifier>(
    store: &mut ChannelStore,
    observed: &ObservedChannel<'_>,
    verifier: &V,
    now: std::time::SystemTime,
) -> Result<(), WorkStoreError> {
    store.check_authority()?;
    let recent = crate::work::certified_recent(observed.certified_at_ms, now);
    let (records, _) = decision::observe_channel(store.state(), observed, recent, verifier)?;
    store.commit_records(records, verifier).await
}

pub fn advance_close<'a, C, T, V>(
    observed: &'a ObservedChannel<'a>,
    sink: &'a T,
    channel: &'a mut C,
    verifier: &'a V,
    now: std::time::SystemTime,
) -> impl Future<Output = Result<CloseProgress, CatchUpError>> + 'a
where
    C: CloseChannel + 'a,
    T: TxSink + ?Sized + 'a,
    V: SigVerifier + 'a,
{
    // Construct the driver outside its caller's poll frame. Its journal
    // futures are too large to compose inline at every call site.
    Box::pin(advance_close_inner(observed, sink, channel, verifier, now))
}

async fn advance_close_inner<C: CloseChannel, T: TxSink + ?Sized, V: SigVerifier>(
    observed: &ObservedChannel<'_>,
    sink: &T,
    channel: &mut C,
    verifier: &V,
    now: std::time::SystemTime,
) -> Result<CloseProgress, CatchUpError> {
    let recent = crate::work::certified_recent(observed.certified_at_ms, now);
    let plan = {
        let mut store = channel.store().await?;
        store.check_authority()?;
        let (records, candidate) =
            decision::observe_channel(store.state(), observed, recent, verifier)
                .map_err(WorkStoreError::from)?;
        let plan = decision::plan_close(&candidate, observed)?;
        drop(candidate);
        store.commit_records(records, verifier).await?;
        plan
    };
    // The same read can retry outstanding submissions without advancing the book.
    if let Some(start_id) = plan.answer
        && let Some(answer) = channel.fix_answer(start_id).await?
    {
        sink.submit(answer).await?;
    }
    for tx in plan.violations {
        sink.submit(tx).await?;
    }
    Ok(match plan.outcome {
        CloseOutcome::Settled => CloseProgress::Settled,
        CloseOutcome::Opened { start_id } => CloseProgress::Opened { start_id },
        CloseOutcome::Contested { start_id, tx } => CloseProgress::ContestedSubmitted {
            start_id,
            outcome: sink.submit(*tx).await?,
        },
        CloseOutcome::Start { valid_through, tx } => CloseProgress::Submitted {
            valid_through,
            outcome: sink.submit(*tx).await?,
        },
        CloseOutcome::Expire { tx } => CloseProgress::ExpirySubmitted {
            outcome: sink.submit(*tx).await?,
        },
        CloseOutcome::Nothing => CloseProgress::Nothing,
    })
}

pub trait CloseChannel: Send {
    /// Borrows the journal until the returned guard is dropped.
    ///
    /// # Errors
    ///
    /// [`CatchUpError::Busy`] when the journal cannot be reached.
    fn store(
        &mut self,
    ) -> impl core::future::Future<
        Output = Result<impl core::ops::DerefMut<Target = ChannelStore> + Send, CatchUpError>,
    > + Send;

    /// Durably fixes an answer before returning its transaction, if one is owed.
    ///
    /// # Errors
    /// [`CatchUpError::Busy`] when the channel cannot be reached, or
    /// [`CatchUpError::Store`] when the journal refuses the answer.
    fn fix_answer(
        &mut self,
        _start_id: StartId,
    ) -> impl core::future::Future<Output = Result<Option<Tx>, CatchUpError>> + Send {
        core::future::ready(Ok(None))
    }
}

impl CloseChannel for ChannelStore {
    async fn store(
        &mut self,
    ) -> Result<impl core::ops::DerefMut<Target = Self> + Send, CatchUpError> {
        Ok(self)
    }
}
