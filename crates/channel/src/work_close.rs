//! Durable statements and settlement of both payment lanes.
mod agreed;
use crate::model::setup::{ObservedChannel, Settlement};
use crate::model::work::PaidChannel;
use crate::work::EndpointError;
use crate::work_store::{
    Channel, ChannelRecord, ChannelStateError, ChannelStore, EdgeConsumed, JobPhase, Role,
    TerminalOutcome, WorkStoreError,
};
pub(crate) use agreed::facts as agreed_facts;
pub use agreed::{AgreedConsent, agreed_close, prepare_agreed};
use hellas_kernel::{
    Authority, BlockHeight, ChannelAction, ChannelRecord as Contest, Edge, LaneCert, Move,
    PartyAuth, Proof, Secp256k1Signer, Side, Sig, SigVerifier, SignedLane, StartId, Terms,
    TurnStatus, Tx, Validity, concede_digest, contest_digest, raise_digest, settle, start_digest,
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

fn action(channel: &PaidChannel, action: ChannelAction) -> Move {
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
    let state = store.state();
    let side = state.side();
    let authority = state
        .channel()
        .payment_terms()
        .parties
        .get(side)
        .authority_of(signer.party_key())
        .ok_or(CloseError::UnauthorizedSigner)?;
    let height = store.state().cursor().0;
    if let Some(start) = store.state().includable_close_start(height) {
        return Ok(start.clone());
    }
    let validity = match store.state().close_intent() {
        Some(held) => held,
        None => {
            let through = height
                .checked_add(hellas_kernel::MAX_START_VALIDITY_BLOCKS)
                .ok_or(CloseError::WindowOverflow { height })?;
            let validity = Validity {
                from: height,
                through,
            };
            store
                .commit(
                    ChannelRecord::CloseIntent { validity },
                    &hellas_kernel::Secp256k1Verifier::new(),
                )
                .await?;
            validity
        }
    };
    let state = store.state();
    if state.check_drained().is_err() {
        return Err(CloseError::Draining);
    }
    let ch = state.channel();
    let own = state.highest_signed_cumulative(side);
    let owed = state.highest_certificate(side.other()).map(signed_lane);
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
            &hellas_kernel::Secp256k1Verifier::new(),
        )
        .await?;
    Ok(start)
}

pub(crate) async fn answer(
    store: &mut ChannelStore,
    signer: &Secp256k1Signer,
    id: StartId,
) -> Result<Option<Tx>, WorkStoreError> {
    let state = store.state();
    let Some(r) = state.pending().filter(|r| r.start_id == id) else {
        return Ok(None);
    };
    let side = state.side();
    let incoming = side.other();
    let ch = state.channel();
    let n = ch.network();
    let e = ch.edge();
    let t = ch.payment_terms_hash();
    let now = BlockHeight::new(state.cursor().0);
    let response = ch.payment_terms().timing.response;
    if !r.can_raise(now, response) {
        return Ok(None);
    }
    let higher = state
        .highest_certificate(incoming)
        .filter(|(cert, _)| cert.cumulative > r.lanes[incoming.index()]);
    if higher.is_none() && r.turn(side, now, response) != TurnStatus::Open {
        return Ok(None);
    }
    let authority = ch
        .payment_terms()
        .parties
        .get(side)
        .authority_of(signer.party_key())
        .ok_or(ChannelStateError::Malformed)?;
    let signed = |h| PartyAuth::new(authority, signer.sign(h).into());
    let a = match higher {
        Some((cert, sig)) => {
            let auth = signed(raise_digest(n, e, t, id, side, &cert));
            ChannelAction::Raise {
                start_id: id,
                side,
                cert: signed_lane((cert, sig)),
                auth,
            }
        }
        _ => ChannelAction::Concede {
            start_id: id,
            side,
            auth: signed(concede_digest(n, e, t, id, side)),
        },
    };
    let m = action(ch, a);
    store
        .commit(
            ChannelRecord::CloseResponded {
                answer: Box::new(m.clone()),
            },
            &hellas_kernel::Secp256k1Verifier::new(),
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
    if edge != store.state().channel().edge() || read.payment.is_some() || read.record.is_some() {
        return Err(ChannelStateError::Malformed.into());
    }
    store.state().anchoring(read.height, &read.payload)?;
    let consumed = if let Some(consumed) = store.state().edge_consumed() {
        consumed
    } else {
        end_open_jobs(store, read.height, read.payload, false, verifier).await?;
        store
            .commit(
                ChannelRecord::EdgeConsumed {
                    height: read.height,
                    payload: read.payload,
                },
                verifier,
            )
            .await?
            .edge_consumed()
            .ok_or(ChannelStateError::Malformed)?
    };
    if store.state().cursor().0 < consumed.height {
        store
            .commit(
                ChannelRecord::Anchored {
                    recent: false,
                    height: consumed.height,
                    payload: consumed.payload,
                    pending: None,
                },
                verifier,
            )
            .await?;
    }
    Ok(consumed)
}

/// Applies one certified read, received at `now`.
pub async fn observe<V: SigVerifier>(
    store: &mut ChannelStore,
    observed: &ObservedChannel<'_>,
    verifier: &V,
    now: std::time::SystemTime,
) -> Result<(), WorkStoreError> {
    let (height, payload) = (observed.height, observed.payload);
    let state = store.state();
    state.anchoring(height, &payload)?;
    let pending = observed.record.copied();
    if let Some(r) = &pending
        && r.edge != state.channel().edge()
    {
        return Err(ChannelStateError::Malformed.into());
    }
    let settlement = match (observed.payment, observed.settlement) {
        (None, Some(Settlement::Verified(proof)))
            if observed.record.is_none()
                && proof.edge == state.channel().edge()
                && proof.height <= height
                && (proof.height != height || proof.payload == payload) =>
        {
            state.check_settlement(proof)?;
            Some(ChannelRecord::SettlementVerified(Box::new(proof.clone())))
        }
        (None, Some(Settlement::Unverifiable))
            if observed.record.is_none() && state.edge_consumed().is_some() =>
        {
            Some(ChannelRecord::SettlementUnverifiable)
        }
        (None, None) => return Err(ChannelStateError::MissingSettlement.into()),
        (Some(_), None) => None,
        _ => return Err(ChannelStateError::Malformed.into()),
    };
    if observed.payment.is_some() && state.edge_consumed().is_some() {
        return Err(ChannelStateError::Malformed.into());
    }
    if observed.payment.is_some() && pending.is_some() {
        store
            .commit(
                ChannelRecord::Anchored {
                    recent: crate::work::certified_recent(observed.certified_at_ms, now),
                    height,
                    payload,
                    pending,
                },
                verifier,
            )
            .await?;
        return end_open_jobs(store, height, payload, true, verifier).await;
    }
    if settlement.is_some() {
        let edge = store.state().channel().edge();
        observe_absence(store, edge, observed, verifier).await?;
    } else if observed.payment.is_some() && pending.is_none() {
        // A missed window leaves too little local evidence to charge credit.
        let gap = height.saturating_sub(state.cursor().0);
        let timely = gap <= 1 || gap < state.channel().payment_terms().timing.response;
        for (work_id, outcome) in expiry_at(state, height, payload, timely)? {
            store
                .commit(ChannelRecord::JobTerminated { work_id, outcome }, verifier)
                .await?;
        }
    }
    if let Some(record) = settlement {
        store.commit(record, verifier).await?;
    }
    store
        .commit(
            ChannelRecord::Anchored {
                recent: crate::work::certified_recent(observed.certified_at_ms, now),
                height,
                payload,
                pending,
            },
            verifier,
        )
        .await?;
    Ok(())
}
pub(crate) async fn end_open_jobs<V: SigVerifier>(
    store: &mut ChannelStore,
    height: u64,
    payload: [u8; 32],
    contest: bool,
    verifier: &V,
) -> Result<(), WorkStoreError> {
    let channel = store.state().channel();
    let open = store
        .state()
        .jobs()
        .filter(|job| !contest || !store.state().awaiting_contest_receipt(job))
        .map(|job| {
            channel
                .deadlines(job.authorization())
                .map(|d| (job.work_id(), d.payment.get()))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(ChannelStateError::from)?;
    for (work_id, deadline) in open {
        store
            .commit(
                ChannelRecord::JobTerminated {
                    work_id,
                    outcome: TerminalOutcome::Expired {
                        deadline,
                        height,
                        payload,
                    },
                },
                verifier,
            )
            .await?;
    }
    Ok(())
}

/// Returns the expired terminal the open job has reached at `height`, if
/// it has reached one.
///
/// Three deadlines, and each is a height past which the job can no longer
/// be paid for.
///
/// - **Acceptance.** A proposal the provider never co-signed cannot be
///   co-signed now, so the job is over. Nobody produced anything.
/// - **Terminal.** Past it there is no result either party can use: the
///   client's own journal refuses a receipt, so a result signed now
///   could never be paid for.
/// - **Payment.** A result exists, it was in time, and the height the
///   client signed to pay by has passed. A client that verified a result
///   and did not pay by then can no longer pay for it, so the job is over;
///   a job whose payment was already issued is terminal and is not
///   touched here.
///
/// Each is an [`TerminalOutcome::Expired`] naming the deadline it crossed
/// and the finalized block that crossed it. The party that spent compute
/// or delivery bears it.
///
/// Both roles apply the deadlines, because each is conclusive for the
/// journal that reached it. A provider's job past one can no longer be
/// paid for. A client's accepted job past its terminal deadline can no
/// longer receive a receipt, so it is over. A client's half-signed
/// proposal is over at the same terminal deadline; at its acceptance
/// deadline it is over only when its exact bytes did not survive replay,
/// because a proposal that can still be retried may still recover a
/// co-signature the provider released before that deadline. A client's
/// result-bearing job is over at its payment deadline: the result can no
/// longer be paid for, and an unpaid result is not a funding obligation.
pub(crate) fn expiry_at(
    state: &crate::work_store::Channel,
    height: u64,
    payload: [u8; 32],
    timely: bool,
) -> Result<Vec<(hellas_auth::Digest, TerminalOutcome)>, WorkStoreError> {
    let mut expired = Vec::new();
    for job in state
        .jobs()
        .filter(|job| !state.awaiting_contest_receipt(job))
    {
        let deadlines = state
            .channel()
            .deadlines(job.authorization())
            .map_err(ChannelStateError::from)?;
        let deadline = match state.job_role(job.authorization().worker) {
            Role::Provider => {
                if height > deadlines.payment.get() {
                    if let Some(default) = state
                        .released_unpaid_at(job, height, payload)
                        .filter(|_| timely)
                    {
                        expired.push((job.work_id(), default));
                        continue;
                    }
                    deadlines.payment.get()
                } else if height > deadlines.terminal.get() && job.result().is_none() {
                    deadlines.terminal.get()
                } else if height > deadlines.acceptance.get() && job.phase() == JobPhase::HalfSigned
                {
                    deadlines.acceptance.get()
                } else {
                    continue;
                }
            }
            Role::Client => {
                // A half-signed proposal whose exact bytes are gone can
                // never be co-signed now: the client cannot even ask.
                // One whose bytes survive keeps the acceptance window
                // open, because the provider may have co-signed before
                // the deadline and the client may still recover that
                // signature; ending it would discard a signed
                // obligation. Past the terminal deadline no result can
                // be paid for by either party, so every unfinished
                // phase is over then.
                if height > deadlines.terminal.get()
                    && job.result().is_none()
                    && matches!(
                        job.phase(),
                        JobPhase::HalfSigned
                            | JobPhase::Accepted
                            | JobPhase::Running
                            | JobPhase::Streaming
                    )
                {
                    deadlines.terminal.get()
                } else if height > deadlines.acceptance.get()
                    && job.phase() == JobPhase::HalfSigned
                    && job.prepared_input().is_empty()
                    && !state.retained_roots().contains_key(&job.work_id())
                {
                    deadlines.acceptance.get()
                } else if height > deadlines.payment.get()
                    && job.result().is_some()
                    && state.payment(job.work_id()).is_none()
                {
                    // The signed window to pay for this result has
                    // closed. A certified terminal is already off the
                    // open-job set, so an issued payment is preserved
                    // untouched rather than re-expired here.
                    deadlines.payment.get()
                } else {
                    continue;
                }
            }
        };
        expired.push((
            job.work_id(),
            TerminalOutcome::Expired {
                deadline,
                height,
                payload,
            },
        ));
    }
    Ok(expired)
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
    let (descriptor, start, evidence) = {
        let mut store = channel.store().await?;
        observe(&mut store, observed, verifier, now).await?;
        let state = store.state();
        if state.edge_consumed().is_some() {
            return Ok(CloseProgress::Settled);
        }
        (
            state.channel().clone(),
            state.includable_close_start(observed.height).cloned(),
            Side::ALL
                .into_iter()
                .filter_map(|side| due_violation(state, observed, side))
                .collect::<Vec<_>>(),
        )
    };
    if let Some(record) = observed.record
        && let Some(answer) = channel.fix_answer(record.start_id).await?
    {
        sink.submit(answer).await?;
    }
    let awaiting_slash = !evidence.is_empty();
    for tx in evidence {
        sink.submit(tx).await?;
    }
    if let Some(record) = observed.record {
        // Inclusion of evidence changes the contest commitment and its payouts.
        if awaiting_slash {
            return Ok(CloseProgress::Opened {
                start_id: record.start_id,
            });
        }
        let edge = observed.payment.ok_or(CloseError::NoContest)?;
        return match contested_close(&descriptor, edge, record, observed.height) {
            Err(CloseError::NotMature) => Ok(CloseProgress::Opened {
                start_id: record.start_id,
            }),
            Err(e) => Err(e.into()),
            Ok(tx) => Ok(CloseProgress::ContestedSubmitted {
                start_id: record.start_id,
                outcome: sink.submit(tx).await?,
            }),
        };
    }
    if let Some(m) = start
        && let ChannelAction::Start { validity, .. } = &m.action
    {
        return Ok(CloseProgress::Submitted {
            valid_through: validity.through,
            outcome: sink.submit(Tx::move_action(m)).await?,
        });
    }
    if observed.height >= descriptor.payment_terms().horizon.get() {
        let expiry = Tx::move_action(action(&descriptor, ChannelAction::Expire));
        return Ok(CloseProgress::ExpirySubmitted {
            outcome: sink.submit(expiry).await?,
        });
    }
    Ok(CloseProgress::Nothing)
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
