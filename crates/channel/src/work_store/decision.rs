//! Pure paid-channel and setup decisions. Drivers own the clock, verified
//! observations and I/O. Validate the whole plan before its first write, then
//! commit each record separately so a restart can resume any durable prefix.

use crate::model::setup::{ObservedChannel, Settlement};
use crate::model::work::{PaidWorkError, PaymentBindingV1, WorkAuthorization, WorkResult, work_id};
use crate::work::{EndpointError, PaymentError, ProposeError, Refusal, WorkRefusal};
use crate::work_close::{CloseError, action, contested_close, due_violation};
use crate::work_open::{FinalizedSetup, SetupDriveError, SetupProgress, setup_query};
use crate::work_store::setup::check_signatures;
use crate::work_store::{
    Applied, Channel, ChannelRecord, ChannelStateError, EdgeConsumed, JobPhase, JobTerminal,
    PaidCertificate, ReceiptSettlement, Role, SetupDecision, SetupEnd, SetupOrigin, SetupRecord,
    SetupState, SetupStateError, TerminalOutcome, WorkStoreError,
};
use hellas_auth::Digest;
use hellas_kernel::{
    BlockHeight, ChannelAction, EdgeId, LaneCert, Move, Side, Sig, SigVerifier, StartId, Tx,
    Validity,
};
use hellas_rpc::protocol::invocation::PreparedInvocation;

/// Post-observation close step for [`crate::work_close::advance_close`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseOutcome {
    Settled,
    Opened { start_id: StartId },
    Contested { start_id: StartId, tx: Box<Tx> },
    Start { valid_through: u64, tx: Box<Tx> },
    Expire { tx: Box<Tx> },
    Nothing,
}

/// Why a paid decision was refused. Refusals never mutate state or emit effects.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PaidRefusal {
    #[error(transparent)]
    Channel(#[from] ChannelStateError),
    #[error(transparent)]
    Setup(#[from] SetupStateError),
    #[error("admission would consume discharge capacity ({len} bytes required)")]
    Capacity { len: usize },
}

impl From<PaidRefusal> for WorkStoreError {
    fn from(refusal: PaidRefusal) -> Self {
        match refusal {
            PaidRefusal::Channel(error) => Self::Channel(error),
            PaidRefusal::Setup(error) => Self::Setup(error),
            PaidRefusal::Capacity { .. } => {
                Self::Storage(crate::work_store::StorageError::Capacity)
            }
        }
    }
}

/// An anchor may prune terminals. Publish their original evidence before
/// staging content, saving the new generation or replacing the held state.
pub struct ChannelWrite<'a> {
    pub publish: Vec<&'a JobTerminal>,
    pub record: Box<ChannelRecord>,
    pub next: Box<Channel>,
}

pub fn apply_channel<'a, V: SigVerifier>(
    prior: &'a Channel,
    mut record: Box<ChannelRecord>,
    supplied: Option<&PreparedInvocation>,
    verifier: &V,
) -> Result<Option<ChannelWrite<'a>>, PaidRefusal> {
    if prior.is_redundant(&record) {
        return Ok(None);
    }
    let mut next = Box::new(prior.clone());
    if next.apply_with_input(&record, verifier, supplied)? == Applied::Redundant {
        return Ok(None);
    }
    next.check_storage_capacity(record.is_new_work())
        .map_err(|len| PaidRefusal::Capacity { len })?;
    let publish = if matches!(*record, ChannelRecord::Anchored { .. }) {
        prior
            .terminals()
            .filter(|t| next.terminal_by_id(t.work_id).is_none())
            .collect()
    } else {
        Vec::new()
    };
    if let ChannelRecord::JobProposed {
        authorization,
        selection,
        ..
    } = record.as_mut()
    {
        let id = work_id(next.channel(), authorization);
        *selection = next
            .job_by_id(id)
            .ok_or(ChannelStateError::Malformed)?
            .selection;
    }
    Ok(Some(ChannelWrite {
        next,
        publish,
        record,
    }))
}

pub fn apply_setup<V: SigVerifier>(
    prior: &SetupState,
    record: &SetupRecord,
    verifier: &V,
) -> Result<Option<Box<SetupState>>, PaidRefusal> {
    check_signatures(record, verifier)?;
    let mut next = Box::new(prior.clone());
    if next.apply(record)? == Applied::Redundant {
        return Ok(None);
    }
    next.check_capacity(record.is_new_work())
        .map_err(|len| PaidRefusal::Capacity { len })?;
    Ok(Some(next))
}

fn push_channel_step<V: SigVerifier>(
    candidate: &mut Channel,
    records: &mut Vec<ChannelRecord>,
    record: ChannelRecord,
    verifier: &V,
) -> Result<(), ChannelStateError> {
    if candidate.apply(&record, verifier)? == Applied::Changed {
        records.push(record);
    }
    Ok(())
}

fn append_expired_open_jobs<V: SigVerifier>(
    candidate: &mut Channel,
    records: &mut Vec<ChannelRecord>,
    height: u64,
    payload: [u8; 32],
    contest: bool,
    verifier: &V,
) -> Result<(), ChannelStateError> {
    let channel = candidate.channel();
    let open = candidate
        .jobs()
        .filter(|job| !contest || !candidate.awaiting_contest_receipt(job))
        .map(|job| {
            channel
                .deadlines(job.authorization())
                .map(|d| (job.work_id(), d.payment.get()))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(ChannelStateError::from)?;
    for (work_id, deadline) in open {
        push_channel_step(
            candidate,
            records,
            ChannelRecord::JobTerminated {
                work_id,
                outcome: TerminalOutcome::Expired {
                    deadline,
                    height,
                    payload,
                },
            },
            verifier,
        )?;
    }
    Ok(())
}

fn apply_absence_steps<V: SigVerifier>(
    candidate: &mut Channel,
    records: &mut Vec<ChannelRecord>,
    edge: EdgeId,
    read: &ObservedChannel<'_>,
    verifier: &V,
) -> Result<EdgeConsumed, ChannelStateError> {
    if edge != candidate.channel().edge() || read.payment.is_some() || read.record.is_some() {
        return Err(ChannelStateError::Malformed);
    }
    candidate.anchoring(read.height, &read.payload)?;
    let consumed = if let Some(consumed) = candidate.edge_consumed() {
        consumed
    } else {
        append_expired_open_jobs(
            candidate,
            records,
            read.height,
            read.payload,
            false,
            verifier,
        )?;
        push_channel_step(
            candidate,
            records,
            ChannelRecord::EdgeConsumed {
                height: read.height,
                payload: read.payload,
            },
            verifier,
        )?;
        candidate
            .edge_consumed()
            .ok_or(ChannelStateError::Malformed)?
    };
    if candidate.cursor().0 < consumed.height {
        push_channel_step(
            candidate,
            records,
            ChannelRecord::Anchored {
                recent: false,
                height: consumed.height,
                payload: consumed.payload,
                pending: None,
            },
            verifier,
        )?;
    }
    Ok(consumed)
}

pub fn observe_absence<V: SigVerifier>(
    prior: &Channel,
    edge: EdgeId,
    read: &ObservedChannel<'_>,
    verifier: &V,
) -> Result<(Vec<ChannelRecord>, EdgeConsumed), ChannelStateError> {
    let mut candidate = prior.clone();
    let mut records = Vec::new();
    let consumed = apply_absence_steps(&mut candidate, &mut records, edge, read, verifier)?;
    Ok((records, consumed))
}

/// A live read can release unpaid work only across a timely height gap.
/// The candidate is also used to check a close before committing any step.
pub fn observe_channel<V: SigVerifier>(
    prior: &Channel,
    observed: &ObservedChannel<'_>,
    recent: bool,
    verifier: &V,
) -> Result<(Vec<ChannelRecord>, Channel), ChannelStateError> {
    let (height, payload) = (observed.height, observed.payload);
    prior.anchoring(height, &payload)?;
    let pending = observed.record.copied();
    if let Some(r) = &pending
        && r.edge != prior.channel().edge()
    {
        return Err(ChannelStateError::Malformed);
    }
    let settlement = match (observed.payment, observed.settlement) {
        (None, Some(Settlement::Verified(proof)))
            if observed.record.is_none()
                && proof.edge == prior.channel().edge()
                && proof.height <= height
                && (proof.height != height || proof.payload == payload) =>
        {
            prior.check_settlement(proof)?;
            Some(ChannelRecord::SettlementVerified(Box::new(proof.clone())))
        }
        (None, Some(Settlement::Unverifiable))
            if observed.record.is_none() && prior.edge_consumed().is_some() =>
        {
            Some(ChannelRecord::SettlementUnverifiable)
        }
        (None, None) => return Err(ChannelStateError::MissingSettlement),
        (Some(_), None) => None,
        _ => return Err(ChannelStateError::Malformed),
    };
    if observed.payment.is_some() && prior.edge_consumed().is_some() {
        return Err(ChannelStateError::Malformed);
    }

    let mut candidate = prior.clone();
    let mut records = Vec::new();
    if observed.payment.is_some() && pending.is_some() {
        push_channel_step(
            &mut candidate,
            &mut records,
            ChannelRecord::Anchored {
                recent,
                height,
                payload,
                pending,
            },
            verifier,
        )?;
        append_expired_open_jobs(
            &mut candidate,
            &mut records,
            height,
            payload,
            true,
            verifier,
        )?;
    } else {
        if settlement.is_some() {
            let edge = candidate.channel().edge();
            apply_absence_steps(&mut candidate, &mut records, edge, observed, verifier)?;
        } else if observed.payment.is_some() && pending.is_none() {
            let gap = height.saturating_sub(candidate.cursor().0);
            let timely = gap <= 1 || gap < candidate.channel().payment_terms().timing.response;
            for (work_id, outcome) in expiry_at(&candidate, height, payload, timely)? {
                push_channel_step(
                    &mut candidate,
                    &mut records,
                    ChannelRecord::JobTerminated { work_id, outcome },
                    verifier,
                )?;
            }
        }
        if let Some(record) = settlement {
            push_channel_step(&mut candidate, &mut records, record, verifier)?;
        }
        push_channel_step(
            &mut candidate,
            &mut records,
            ChannelRecord::Anchored {
                recent,
                height,
                payload,
                pending,
            },
            verifier,
        )?;
    }
    Ok((records, candidate))
}

#[derive(Debug, PartialEq, Eq)]
pub struct ClosePlan {
    pub answer: Option<StartId>,
    pub violations: Vec<Tx>,
    pub outcome: CloseOutcome,
}

pub fn plan_close(
    state: &Channel,
    observed: &ObservedChannel<'_>,
) -> Result<ClosePlan, CloseError> {
    if state.edge_consumed().is_some() {
        return Ok(ClosePlan {
            answer: None,
            violations: Vec::new(),
            outcome: CloseOutcome::Settled,
        });
    }
    let violations: Vec<_> = Side::ALL
        .into_iter()
        .filter_map(|side| due_violation(state, observed, side))
        .collect();
    let descriptor = state.channel();
    let outcome = if let Some(record) = observed.record {
        if !violations.is_empty() {
            CloseOutcome::Opened {
                start_id: record.start_id,
            }
        } else {
            let edge = observed.payment.ok_or(CloseError::NoContest)?;
            match contested_close(descriptor, edge, record, observed.height) {
                Err(CloseError::NotMature) => CloseOutcome::Opened {
                    start_id: record.start_id,
                },
                Err(CloseError::Unpayable) => return Err(CloseError::Unpayable),
                Err(_) => return Err(CloseError::NoContest),
                Ok(tx) => CloseOutcome::Contested {
                    start_id: record.start_id,
                    tx: Box::new(tx),
                },
            }
        }
    } else if let Some(start) = state.includable_close_start(observed.height)
        && let ChannelAction::Start { validity, .. } = &start.action
    {
        CloseOutcome::Start {
            valid_through: validity.through,
            tx: Box::new(Tx::move_action(start.clone())),
        }
    } else if observed.height >= descriptor.payment_terms().horizon.get() {
        CloseOutcome::Expire {
            tx: Box::new(Tx::move_action(action(descriptor, ChannelAction::Expire))),
        }
    } else {
        CloseOutcome::Nothing
    };
    Ok(ClosePlan {
        answer: observed.record.map(|r| r.start_id),
        violations,
        outcome,
    })
}

pub fn recover_channel<V: SigVerifier>(
    prior: &Channel,
    proposal_recoverable: bool,
    verifier: &V,
) -> Result<Vec<ChannelRecord>, ChannelStateError> {
    let mut candidate = prior.clone();
    let mut records = Vec::new();
    let (height, payload) = candidate.cursor();
    // Cold-open recovery never has a timely observation to charge ReleasedUnpaid.
    for (work_id, outcome) in expiry_at(&candidate, height, payload, false)? {
        push_channel_step(
            &mut candidate,
            &mut records,
            ChannelRecord::JobTerminated { work_id, outcome },
            verifier,
        )?;
    }
    if !proposal_recoverable
        && let Some(work_id) = candidate.job_book().pending_proposal()
        && candidate
            .job_by_id(work_id)
            .is_some_and(|job| job.phase() == JobPhase::HalfSigned)
    {
        push_channel_step(
            &mut candidate,
            &mut records,
            ChannelRecord::ProposalExchange {
                work_id,
                pending: false,
            },
            verifier,
        )?;
    }
    Ok(records)
}

#[derive(Debug, PartialEq, Eq)]
pub enum SetupAction {
    Submit(Box<Tx>),
    Mount(SetupOrigin),
    Progress(SetupProgress),
}

pub fn advance_setup<V: SigVerifier>(
    prior: &SetupState,
    read: &FinalizedSetup,
    verifier: &V,
) -> Result<(Vec<SetupRecord>, SetupAction), SetupDriveError> {
    let known = |progress| Ok((Vec::new(), SetupAction::Progress(progress)));
    match prior.end() {
        Some(SetupEnd::Aborted(abort)) => return known(SetupProgress::Aborted(abort)),
        Some(SetupEnd::Faulted(fault)) => return known(SetupProgress::Faulted(fault)),
        Some(SetupEnd::Complete) | None => {}
    }
    let Some(query) = setup_query(prior) else {
        return known(SetupProgress::AwaitingCounterparty);
    };
    if query != read.query || prior.observed_height().is_some_and(|h| read.height < h) {
        return known(SetupProgress::AwaitingFinalizedState);
    }
    if let Some(origin) = prior.origin() {
        return Ok((Vec::new(), SetupAction::Mount(origin)));
    }
    let mut candidate = prior.clone();
    let mut records = Vec::new();
    let mut step = |state: &mut SetupState, record| -> Result<(), WorkStoreError> {
        check_signatures(&record, verifier)?;
        if state.apply(&record)? == Applied::Changed {
            records.push(record);
        }
        Ok(())
    };
    let observed = read.observed();
    if let Some(observation) = candidate.observe(&observed) {
        step(&mut candidate, SetupRecord::Observed(observation))?;
    }
    let action = match candidate.decide(&observed) {
        SetupDecision::SubmitOpen => {
            step(&mut candidate, SetupRecord::OpenSubmissionStarted)?;
            let tx = candidate
                .open_tx()
                .ok_or(SetupDriveError::NothingRetained)?;
            SetupAction::Submit(Box::new(tx))
        }
        SetupDecision::Complete => {
            let edge = candidate.edge().ok_or(SetupDriveError::CloseNotArmed)?;
            let record = SetupRecord::Complete {
                edge,
                origin_height: read.height,
                origin_payload: read.payload,
            };
            step(&mut candidate, record)?;
            SetupAction::Mount(
                candidate
                    .origin()
                    .ok_or(WorkStoreError::Setup(SetupStateError::Malformed))?,
            )
        }
        SetupDecision::Abort(abort) => {
            let outcome = SetupEnd::Aborted(abort);
            step(&mut candidate, SetupRecord::Ended { outcome })?;
            SetupAction::Progress(SetupProgress::Aborted(abort))
        }
        SetupDecision::Fault(fault) => {
            let outcome = SetupEnd::Faulted(fault);
            step(&mut candidate, SetupRecord::Ended { outcome })?;
            SetupAction::Progress(SetupProgress::Faulted(fault))
        }
        SetupDecision::AwaitingCounterparty => {
            SetupAction::Progress(SetupProgress::AwaitingCounterparty)
        }
    };
    Ok((records, action))
}

fn classify_payment_status(
    state: &Channel,
    work_id: Digest,
    certificate: LaneCert,
) -> Result<u64, PaymentError> {
    let cumulative = certificate.cumulative;
    if let Some(ReceiptSettlement::SettledShort { paid, shortfall }) =
        state.receipt_settlement(work_id)
    {
        Err(PaymentError::SettledShort {
            cumulative,
            paid,
            shortfall,
        })
    } else if state.receipt_settlement(work_id) == Some(ReceiptSettlement::Unverifiable) {
        Err(PaymentError::SettlementUnverifiable { cumulative })
    } else if state.edge_consumed().is_some() && state.settlement().is_none() {
        Err(PaymentError::AwaitingConfirmation { cumulative })
    } else if cumulative <= state.ledger(certificate.payer).credited_cumulative() {
        Ok(cumulative)
    } else if state.pending().is_some_and(|record| {
        !record.can_raise(
            BlockHeight::new(state.cursor().0),
            state.channel().payment_terms().timing.response,
        )
    }) {
        Err(PaymentError::CooperativeOnly { cumulative })
    } else {
        Err(PaymentError::AwaitingConfirmation { cumulative })
    }
}

// A non-credit status can accompany a new durable receipt. The driver
// must commit the record before returning the status to the payer.
pub struct Admission {
    pub record: Option<ChannelRecord>,
    pub status: Result<u64, PaymentError>,
}

pub fn admit_payment<V: SigVerifier>(
    prior: &Channel,
    certificate: LaneCert,
    binding: Box<PaymentBindingV1>,
    binding_signature: Sig,
    certificate_signature: Sig,
    defer: bool,
    verifier: &V,
) -> Result<Admission, ChannelStateError> {
    let work_id = binding.work_id;
    let signed_result = prior
        .job_by_id(work_id)
        .and_then(|job| job.result().copied())
        .or_else(|| {
            prior
                .terminal_by_id(work_id)
                .and_then(|terminal| match &terminal.outcome {
                    TerminalOutcome::Certified { signed_result, .. } => Some(**signed_result),
                    _ => None,
                })
        })
        .ok_or_else(|| {
            if let Some(terminal) = prior.terminal_by_id(work_id) {
                ChannelStateError::Terminated {
                    step: "crediting a payment",
                    outcome: terminal.outcome.name(),
                }
            } else if let Some(job) = prior.job_by_id(work_id) {
                ChannelStateError::WrongPhase {
                    step: "crediting a payment",
                    phase: job.phase().name(),
                }
            } else {
                ChannelStateError::WrongChannel {
                    field: "binding work_id",
                }
            }
        })?;
    let outcome = TerminalOutcome::Certified {
        settlement: prior.receipt_settlement(work_id),
        signed_result: Box::new(signed_result),
        certificate,
        binding,
        binding_signature,
        certificate_signature,
    };
    let record = if defer {
        ChannelRecord::ReceiptRetained { work_id, outcome }
    } else {
        ChannelRecord::JobTerminated { work_id, outcome }
    };
    let mut candidate = prior.clone();
    let applied = candidate.apply(&record, verifier)?;
    let status = classify_payment_status(&candidate, work_id, certificate);
    Ok(Admission {
        record: (applied == Applied::Changed).then_some(record),
        status,
    })
}

pub fn prior_acceptance(
    prior: &Channel,
    authorization: &WorkAuthorization,
    work_id: Digest,
) -> Result<Option<Sig>, Refusal> {
    if let Some(retained) = prior
        .job_by_id(work_id)
        .and_then(|job| job.provider_signature())
    {
        return Ok(Some(retained));
    }
    if let Some(terminal) = prior.terminal_by_id(work_id) {
        return Err(Refusal::new(
            WorkRefusal::Conflict,
            format!("the job ended permanently as {}", terminal.outcome.name()),
        ));
    }
    let (height, _) = prior.cursor();
    let acceptance = prior.channel().deadlines(authorization)?.acceptance.get();
    if height > acceptance {
        return Err(PaidWorkError::AcceptanceExpired {
            height,
            deadline: acceptance,
        }
        .into());
    }
    Ok(None)
}

pub fn retry_proposal<V: SigVerifier>(
    prior: &Channel,
    work_id: Digest,
    verifier: &V,
) -> Result<Option<ChannelRecord>, ProposeError> {
    let job = prior.job_by_id(work_id).ok_or(ProposeError::NoOpenJob)?;
    if job.phase() != JobPhase::HalfSigned {
        return Err(ProposeError::JobInFlight { phase: job.phase() });
    }
    if prior
        .job_book()
        .pending_proposal()
        .is_some_and(|held| held != work_id)
    {
        return Err(ProposeError::Conflict);
    }
    if job.prepared_input().is_empty() {
        return Err(hellas_store::content::Error::Missing.into());
    }
    let record = ChannelRecord::ProposalExchange {
        work_id,
        pending: true,
    };
    let changed = prior
        .clone()
        .apply(&record, verifier)
        .map_err(WorkStoreError::from)?;
    Ok((changed == Applied::Changed).then_some(record))
}

pub enum PaymentPlan<'a> {
    Retained(Box<PaidCertificate>),
    Sign {
        authorization: &'a WorkAuthorization,
        result: &'a WorkResult,
        signature: &'a Sig,
    },
}

pub fn plan_payment(
    prior: &Channel,
    work_id: Digest,
    observation: Result<(), EndpointError>,
) -> Result<PaymentPlan<'_>, PaymentError> {
    if let Some(retained) = prior.payment(work_id) {
        return Ok(PaymentPlan::Retained(Box::new(retained)));
    }
    if prior.signatures_frozen() {
        return Err(EndpointError::NotAdmitting.into());
    }
    observation?;
    let job = prior.job_by_id(work_id).ok_or(PaymentError::NoSuchJob)?;
    let Some((result, signature)) = job.result() else {
        return Err(PaymentError::NotPayable { phase: job.phase() });
    };
    Ok(PaymentPlan::Sign {
        authorization: job.authorization(),
        result,
        signature,
    })
}

pub enum StartAction {
    Retained(Box<Move>),
    Draining,
    Sign {
        validity: Validity,
        own: u64,
        owed: Option<(LaneCert, Sig)>,
    },
}

pub fn plan_start<V: SigVerifier>(
    prior: &Channel,
    verifier: &V,
) -> Result<(Option<ChannelRecord>, StartAction), CloseError> {
    let side = prior.side();
    let height = prior.cursor().0;
    if let Some(start) = prior.includable_close_start(height) {
        return Ok((None, StartAction::Retained(Box::new(start.clone()))));
    }
    let mut candidate;
    let (intent, state, validity) = if let Some(validity) = prior.close_intent() {
        (None, prior, validity)
    } else {
        let through = height
            .checked_add(hellas_kernel::MAX_START_VALIDITY_BLOCKS)
            .ok_or(CloseError::WindowOverflow { height })?;
        let validity = Validity {
            from: height,
            through,
        };
        let record = ChannelRecord::CloseIntent { validity };
        candidate = prior.clone();
        candidate
            .apply(&record, verifier)
            .map_err(WorkStoreError::from)?;
        (Some(record), &candidate, validity)
    };
    // A new intent must be committed even if jobs still need to drain.
    let action = if state.check_drained().is_err() {
        StartAction::Draining
    } else {
        StartAction::Sign {
            validity,
            own: state.highest_signed_cumulative(side),
            owed: state.highest_certificate(side.other()),
        }
    };
    Ok((intent, action))
}

pub enum Answer {
    Raise(LaneCert, Sig),
    Concede,
}

pub fn plan_answer(prior: &Channel, start_id: StartId) -> Option<Answer> {
    let r = prior.pending().filter(|r| r.start_id == start_id)?;
    let side = prior.side();
    let incoming = side.other();
    let now = BlockHeight::new(prior.cursor().0);
    let response = prior.channel().payment_terms().timing.response;
    if !r.can_raise(now, response) {
        return None;
    }
    if let Some((cert, sig)) = prior
        .highest_certificate(incoming)
        .filter(|(cert, _)| cert.cumulative > r.lanes[incoming.index()])
    {
        return Some(Answer::Raise(cert, sig));
    }
    (r.turn(side, now, response) == hellas_kernel::TurnStatus::Open).then_some(Answer::Concede)
}

/// Returns the expired terminals reached by open jobs at `height`.
fn expiry_at(
    state: &Channel,
    height: u64,
    payload: [u8; 32],
    timely: bool,
) -> Result<Vec<(Digest, TerminalOutcome)>, ChannelStateError> {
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

// The capacity crash fixture calls only the admission boundary.
#[cfg(test)]
pub(super) mod admission {
    use super::*;
    pub enum PaidFacts<'a> {
        Channel(&'a Channel),
    }
    pub enum PaidCommand {
        ApplyChannel(Box<ChannelRecord>),
    }
    pub struct VerifiedObservations;
    impl VerifiedObservations {
        pub fn none() -> Self {
            Self
        }
    }
    pub fn decide_paid(
        PaidFacts::Channel(prior): &PaidFacts<'_>,
        PaidCommand::ApplyChannel(record): PaidCommand,
        _: &VerifiedObservations,
    ) -> Result<(), PaidRefusal> {
        apply_channel(
            prior,
            record,
            None,
            &hellas_kernel::Secp256k1Verifier::new(),
        )
        .map(drop)
    }
}
#[cfg(test)]
pub(super) use admission::*;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::setup::{ObservedChannel, Settlement, SettlementEvidence};
    use crate::model::work::{
        encode_transcript, next_payment, payment_binding_digest, result_digest, signing_hash,
    };
    use crate::test_support::channel as fx;
    use crate::work_store::{SetupAbort, SetupRecord, SetupState};
    use hellas_kernel::{ChannelAction, Secp256k1Verifier, SignedWorkResult, WorkViolationKind};

    #[test]
    fn setup_retries_reuse_the_open_and_mount_the_same_origin() {
        let v = Secp256k1Verifier::new();
        let mut setup = SetupState::new(fx::network(), fx::setup_offer().setup_id(), Side::B);
        for record in fx::provider_setup_records() {
            let next = apply_setup(&setup, &record, &v).unwrap().unwrap();
            assert_eq!(setup.apply(&record).unwrap(), Applied::Changed);
            assert_eq!(*next, setup);
            assert!(apply_setup(&setup, &record, &v).unwrap().is_none());
        }
        let open = fx::setup_read(&setup, 1, None);
        let mut spent = open.clone();
        spent.live_funding.clear();
        let abort = SetupAbort::FundingSpent;
        assert_eq!(
            advance_setup(&setup, &spent, &v).unwrap(),
            (
                vec![SetupRecord::Ended {
                    outcome: SetupEnd::Aborted(abort)
                }],
                SetupAction::Progress(SetupProgress::Aborted(abort))
            )
        );
        let submit = SetupAction::Submit(Box::new(setup.open_tx().unwrap()));
        let intent = SetupRecord::OpenSubmissionStarted;
        let (steps, action) = advance_setup(&setup, &open, &v).unwrap();
        assert_eq!(steps.as_slice(), std::slice::from_ref(&intent));
        assert_eq!(action, submit);
        setup.apply(&intent).unwrap();
        assert_eq!(advance_setup(&setup, &open, &v).unwrap(), (vec![], submit));

        let live = fx::setup_read(&setup, 2, Some(fx::payment_object()));
        let observed = SetupRecord::Observed(setup.observe(&live.observed()).unwrap());
        let origin = SetupOrigin {
            edge: setup.edge().unwrap(),
            height: live.height,
            payload: live.payload,
        };
        let complete = SetupRecord::Complete {
            edge: origin.edge,
            origin_height: origin.height,
            origin_payload: origin.payload,
        };
        let (steps, action) = advance_setup(&setup, &live, &v).unwrap();
        assert_eq!(steps, [observed, complete]);
        assert_eq!(action, SetupAction::Mount(origin));
        for record in steps {
            setup.apply(&record).unwrap();
        }
        assert_eq!(advance_setup(&setup, &live, &v).unwrap(), (vec![], action));
        assert_eq!(
            apply_setup(&setup, &intent, &v),
            Err(PaidRefusal::Setup(SetupStateError::Ended(
                SetupEnd::Complete
            )))
        );
    }

    #[test]
    fn paid_prefixes_retain_exact_signatures_and_settle_once() {
        let v = Secp256k1Verifier::new();
        let ready = fx::ready();
        let mut ch = Channel::new(ready.channel().clone(), Side::B, fx::origin());
        let mut auth = fx::authorization();
        auth.anchor = fx::anchor_at(fx::origin().height);
        let id = work_id(ready.channel(), &auth);
        let input = fx::bundle(fx::NONCE);
        let in_bytes: bytes::Bytes = input.canonical_bytes().unwrap().into();
        let csig = fx::client().sign(fx::job_consent(id, Side::A));
        let psig = fx::provider().sign(fx::job_consent(id, Side::B));
        let evs = fx::transcript_for(&input.request, &[42]);
        let res = crate::job::paid_terminal_result(
            ready.channel(),
            &auth,
            ready.invocation_policy(),
            &input,
            &evs,
        )
        .unwrap();
        let rsig = fx::provider().sign(signing_hash(result_digest(ready.channel(), &res)));
        let tr: bytes::Bytes = encode_transcript(&evs).unwrap().into();
        let (cert, bind) = next_payment(ready.channel(), &auth, &res, 0).unwrap();
        let bsig = fx::client().sign(signing_hash(payment_binding_digest(ready.channel(), &bind)));
        let ksig = fx::client().sign(cert.digest(fx::network()));
        let trace = [
            ChannelRecord::JobProposed {
                selection: None,
                authorization: auth,
                client_signature: csig,
                prepared_input: in_bytes,
                retained_tree: None,
            },
            ChannelRecord::JobAccepted {
                work_id: id,
                provider_signature: psig,
                retained_tree: None,
            },
            ChannelRecord::JobRunning { work_id: id },
            ChannelRecord::JobResult {
                work_id: id,
                result: res,
                provider_signature: rsig,
                transcript: tr,
                retained_tree: None,
            },
            ChannelRecord::PlaintextReleased { work_id: id },
            ChannelRecord::JobTerminated {
                work_id: id,
                outcome: TerminalOutcome::Certified {
                    settlement: None,
                    signed_result: Box::new((res, rsig)),
                    certificate: cert,
                    binding: Box::new(bind),
                    binding_signature: bsig,
                    certificate_signature: ksig,
                },
            },
        ];

        // Each column is a command in trace order. Check every ordered pair
        // at each prefix, including streaming before the final result.
        #[derive(Clone, Copy, Debug)]
        enum Expected {
            Refuse,
            Same,
            Enter(JobPhase),
            Credit,
        }
        use Expected::{Credit, Enter, Refuse as X, Same};
        use JobPhase::{Accepted, Delivered, HalfSigned, Ready, Running, Streaming, Verified};
        let step = |state: &Channel, i: usize| {
            let expected = match state.job_by_id(id).map(|j| j.phase()) {
                None if state.payment(id).is_some() => [X, X, X, X, X, Same],
                None => [Enter(HalfSigned), X, X, X, X, X],
                Some(HalfSigned) => [Same, Enter(Accepted), X, X, X, X],
                Some(Accepted) => [Same, Same, Enter(Running), X, X, X],
                Some(Running) => [Same, Same, Same, Enter(Ready), Enter(Streaming), X],
                Some(Streaming) => [Same, Same, Same, Enter(Delivered), Same, X],
                Some(Ready) => [Same, Same, X, Same, Enter(Delivered), X],
                Some(Delivered) => [Same, Same, X, Same, Same, Credit],
                Some(Verified) => panic!("a provider never verifies its own job"),
            }[i];
            let actual = apply_channel(state, Box::new(trace[i].clone()), None, &v);
            let mut direct = state.clone();
            let write = match (expected, direct.apply(&trace[i], &v), actual) {
                (X, Err(reason), Err(PaidRefusal::Channel(error))) if reason == error => {
                    return None;
                }
                (Same, Ok(Applied::Redundant), Ok(None)) => return None,
                (Enter(phase), Ok(Applied::Changed), Ok(Some(write))) => {
                    assert_eq!(write.next.job_by_id(id).unwrap().phase(), phase);
                    write
                }
                (Credit, Ok(Applied::Changed), Ok(Some(write))) => {
                    assert_eq!(
                        write.next.ledger(Side::A).credited_cumulative(),
                        cert.cumulative
                    );
                    assert_eq!(write.next.payment(id).unwrap().binding, bind);
                    write
                }
                _ => panic!("unexpected result for command {i}, expected {expected:?}"),
            };
            assert_eq!(*write.next, direct);
            assert_eq!(*write.record, trace[i]);
            assert!(write.publish.is_empty());
            Some(write.next)
        };
        let (payment, prefix) = trace.split_last().unwrap();
        for index in 0..trace.len() {
            for first in 0..trace.len() {
                let next = step(&ch, first);
                for second in 0..trace.len() {
                    step(next.as_deref().unwrap_or(&ch), second);
                }
            }
            if index < prefix.len() {
                ch = *step(&ch, index).unwrap();
            }
        }
        assert_eq!(prior_acceptance(&ch, &auth, id).ok(), Some(Some(psig)));
        let admit = |prior: &Channel, certificate| {
            admit_payment(prior, certificate, Box::new(bind), bsig, ksig, false, &v)
        };
        let paid = admit(&ch, cert).unwrap();
        assert_eq!(paid.record.as_ref(), Some(payment));
        assert_eq!(paid.status.unwrap(), cert.cumulative);
        let mut cch = *step(&ch, prefix.len()).unwrap();
        let duplicate = admit(&cch, cert).unwrap();
        assert!(duplicate.record.is_none());
        assert_eq!(duplicate.status.unwrap(), cert.cumulative);
        let mut bad = cert;
        bad.cumulative += 1;
        assert!(matches!(
            admit(&cch, bad),
            Err(ChannelStateError::Terminated { .. })
        ));
        assert_eq!(cch.payment(id).unwrap().certificate, cert);
        let PaymentPlan::Retained(saved) =
            plan_payment(&cch, id, Err(EndpointError::NotAdmitting)).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            (saved.binding_signature, saved.certificate_signature),
            (bsig, ksig)
        );

        let (
            intent,
            StartAction::Sign {
                validity,
                own,
                owed,
            },
        ) = plan_start(&cch, &v).unwrap()
        else {
            panic!()
        };
        assert_eq!(intent, Some(ChannelRecord::CloseIntent { validity }));
        assert_eq!((own, owed), (0, Some((cert, ksig))));
        cch.apply(&intent.unwrap(), &v).unwrap();
        let owed_l = owed.map(|(c, s)| hellas_kernel::SignedLane {
            cert: c,
            auth: hellas_kernel::PartyAuth::new(hellas_kernel::Authority::Signer, s.into()),
        });
        let sd = hellas_kernel::start_digest(
            fx::network(),
            ready.channel().edge(),
            ready.channel().payment_terms_hash(),
            Side::B,
            own,
            owed_l.as_ref().map(|s| &s.cert),
            validity,
        );
        let smove = action(
            ready.channel(),
            ChannelAction::Start {
                opener: Side::B,
                own,
                owed: owed_l,
                validity,
                auth: hellas_kernel::PartyAuth::new(
                    hellas_kernel::Authority::Signer,
                    fx::provider().sign(sd).into(),
                ),
            },
        );
        cch.apply(
            &ChannelRecord::ClosePrepared {
                start: Box::new(smove.clone()),
            },
            &v,
        )
        .unwrap();
        let (record, StartAction::Retained(saved)) = plan_start(&cch, &v).unwrap() else {
            panic!()
        };
        assert!(record.is_none());
        assert_eq!(*saved, smove);
        let sh = cch.cursor().0 + 2;
        let sev = SettlementEvidence {
            edge: ready.channel().edge(),
            height: sh,
            payload: fx::payload_at(sh),
            lanes: [cert.cumulative, 0],
            payouts: vec![],
        };
        let sread_ch = ObservedChannel {
            height: sh,
            certified_at_ms: fx::now_ms(),
            payload: fx::payload_at(sh),
            payment: None,
            record: None,
            settlement: Some(&Settlement::Verified(sev)),
        };
        let (records, settled) = observe_channel(&cch, &sread_ch, true, &v).unwrap();
        assert!(matches!(
            records.as_slice(),
            [
                ChannelRecord::EdgeConsumed { .. },
                ChannelRecord::Anchored { .. },
                ChannelRecord::SettlementVerified(_),
            ]
        ));
        let (retry, again) = observe_channel(&settled, &sread_ch, true, &v).unwrap();
        assert!(retry.is_empty());
        assert_eq!(again, settled);
        for state in [&settled, &again] {
            assert_eq!(
                plan_close(state, &sread_ch).unwrap(),
                ClosePlan {
                    answer: None,
                    violations: vec![],
                    outcome: CloseOutcome::Settled,
                }
            );
        }
        let behind = ObservedChannel {
            height: sh - 1,
            certified_at_ms: fx::now_ms(),
            payload: fx::payload_at(sh - 1),
            payment: None,
            record: None,
            settlement: None,
        };
        assert_eq!(
            observe_channel(&settled, &behind, true, &v),
            Err(ChannelStateError::CursorBehind {
                held: sh,
                actual: sh - 1
            })
        );

        // Retrying a pending exchange must neither change the signed input nor
        // allocate a second record. Missing content retires just the exchange.
        let mut c_ch = Channel::new(ready.channel().clone(), Side::A, fx::origin());
        c_ch.apply(&trace[0], &v).unwrap();
        assert!(retry_proposal(&c_ch, id, &v).unwrap().is_none());
        assert!(recover_channel(&c_ch, true, &v).unwrap().is_empty());
        let release = ChannelRecord::ProposalExchange {
            work_id: id,
            pending: false,
        };
        assert_eq!(
            recover_channel(&c_ch, false, &v).unwrap(),
            std::slice::from_ref(&release)
        );
        let mut recovered = c_ch.clone();
        recovered.apply(&release, &v).unwrap();
        assert_eq!(
            retry_proposal(&recovered, id, &v).unwrap(),
            Some(ChannelRecord::ProposalExchange {
                work_id: id,
                pending: true
            })
        );
        assert_eq!(recovered.job_by_id(id).unwrap().client_signature(), csig);

        let past = ready.channel().deadlines(&auth).unwrap().payment.get() + 1;
        let mut adv = ch.clone();
        adv.apply(
            &ChannelRecord::Anchored {
                height: past - 1,
                payload: fx::payload_at(past - 1),
                recent: true,
                pending: None,
            },
            &v,
        )
        .unwrap();
        let edge_obj = fx::payment_object();
        let t_obs = fx::observed_at(past, &edge_obj, None);
        let payload = t_obs.payload;
        let anchor = |recent| ChannelRecord::Anchored {
            recent,
            height: past,
            payload,
            pending: None,
        };
        let end = |outcome| ChannelRecord::JobTerminated {
            work_id: id,
            outcome,
        };
        let released = TerminalOutcome::ReleasedUnpaid {
            payer: Side::A,
            height: past,
            payload,
            price: auth.price,
        };
        let expired = TerminalOutcome::Expired {
            deadline: past - 1,
            height: past,
            payload,
        };
        let (live, _) = observe_channel(&adv, &t_obs, true, &v).unwrap();
        assert_eq!(live, [end(released), anchor(true)]);
        // A cold reopen knows the height but cannot charge for a timely release.
        adv.apply(&anchor(false), &v).unwrap();
        assert_eq!(recover_channel(&adv, true, &v).unwrap(), [end(expired)]);

        c_ch.apply(&trace[1], &v).unwrap();
        let evs2 = fx::transcript_for(&input.request, &[99]);
        let res2 = crate::job::paid_terminal_result(
            ready.channel(),
            &auth,
            ready.invocation_policy(),
            &input,
            &evs2,
        )
        .unwrap();
        let sw1 = SignedWorkResult {
            result: res,
            signature: rsig,
        };
        let sw2 = SignedWorkResult {
            result: res2,
            signature: fx::provider().sign(signing_hash(result_digest(ready.channel(), &res2))),
        };
        for [a, b] in [[sw1, sw2], [sw2, sw1]] {
            let witness = |signed| Box::new(ChannelRecord::ResultWitnessed { signed });
            let first = apply_channel(&c_ch, witness(a), None, &v)
                .unwrap()
                .unwrap()
                .next;
            assert!(
                apply_channel(&first, witness(a), None, &v)
                    .unwrap()
                    .is_none()
            );
            let second = apply_channel(&first, witness(b), None, &v)
                .unwrap()
                .unwrap()
                .next;
            let obs = fx::observed_at(second.cursor().0, &edge_obj, None);
            let (records, state) = observe_channel(&second, &obs, true, &v).unwrap();
            assert!(records.is_empty());
            let evidence = hellas_kernel::WorkViolation {
                authorization: auth,
                signatures: [csig, psig],
                first: b,
                kind: WorkViolationKind::Equivocation(a),
            };
            let tx = Tx::move_action(action(
                ready.channel(),
                ChannelAction::Violate {
                    against: Side::B,
                    evidence,
                },
            ));
            assert_eq!(
                plan_close(&state, &obs).unwrap(),
                ClosePlan {
                    answer: None,
                    violations: vec![tx],
                    outcome: CloseOutcome::Nothing,
                }
            );
        }
    }

    #[tokio::test]
    async fn refusals_and_duplicates_leave_the_committed_generation_unchanged() {
        let ready = fx::ready();
        let v = Secp256k1Verifier::new();
        let dir = tempfile::tempdir().unwrap();
        let mut store = fx::store_at(dir.path(), &ready, Side::B, fx::CURSOR).await;
        let (snap, len0) = (store.state().clone(), store.revision());
        let stale = ChannelRecord::Anchored {
            height: fx::CURSOR - 1,
            payload: fx::payload_at(fx::CURSOR - 1),
            recent: true,
            pending: None,
        };
        assert!(matches!(store.commit(stale, &v).await,
            Err(WorkStoreError::Channel(ChannelStateError::CursorBehind { held, actual }))
                if held == fx::CURSOR && actual == fx::CURSOR - 1));
        assert_eq!((store.state(), store.revision()), (&snap, len0));
        let rec = ChannelRecord::Anchored {
            height: fx::CURSOR + 1,
            payload: fx::payload_at(fx::CURSOR + 1),
            recent: true,
            pending: None,
        };
        store.commit(rec.clone(), &v).await.unwrap();
        let len1 = store.revision();
        store.commit(rec, &v).await.unwrap();
        assert_eq!((len1, store.revision()), (len0 + 1, len1));
        store.close().await.unwrap();
        store.content_store().close().await;
    }
}
