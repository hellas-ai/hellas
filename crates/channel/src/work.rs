//! The paid-work wire: how a client proposes one job and a provider
//! accepts or refuses it.
//!
//! # What crosses the wire
//!
//! Canonical private records and content references. `AcceptWorkRequest`
//! carries canonical [`WorkAuthorization`] bytes and a content reference
//! to the prepared input transferred by scoped Content.Upload. Signatures cover the
//! canonical authorization and its exact input commitment.
//!
//! # The order
//!
//! Both endpoints obey the same rule, which is [`crate::work_store`]'s:
//! **the state that authorises a signature is committed before the
//! signature leaves the process.** Power mode also flushes the commit.
//!
//! The client reserves its nonce, builds and signs the authorization,
//! and commits the signature — all before the request is handed to a
//! transport. The provider commits the client's proposal, which is what
//! reserves its compute credit, then signs, then commits its own
//! signature, and only then answers. A crash anywhere in either sequence
//! costs a round trip and at most one burnt proposal nonce: the retry
//! finds the durable record, returns the retained bytes, and reserves no
//! credit twice.
//!
//! The one thing neither endpoint can promise is delivery. A provider
//! that crashes after its commit and before its reply reaches
//! the client has co-signed a job the client does not know is accepted;
//! the client's retry is what resolves that, and the acceptance deadline
//! is what bounds how long it may try.
//!
//! # Idempotence
//!
//! By `work_id`, which is the authorization's own digest. A retry of the
//! same proposal returns the retained co-signature without re-checking
//! deadlines — the answer was already given, and a deadline that passed
//! since cannot unsay it. A *different* proposal while one is in flight
//! is refused, never queued.
//!
//! # Running what was accepted
//!
//! [`run_accepted_work`] is the second half, and it obeys the same rule
//! in the one place it matters most: the running marker is committed
//! before the backend is called. It is not a wire exchange — there is no
//! Run RPC here — but it is the same store, the same channel, and the
//! same `work_id`, so it lives beside the acceptance that authorised it.
//!
//! The property it exists for: **for one `work_id`, at most one call in
//! the lifetime of one home database ever invokes the backend.** Two durable
//! facts carry it, and neither alone does. The provider burns each
//! proposal nonce it sees, so one `work_id` opens at most one job, ever
//! — ending a job does not give its nonce back. And the store takes a
//! running marker only from the accepted phase, so one job crosses into
//! running at most once; every later call reads that phase and answers
//! from it instead of invoking. Deleting the home database forfeits both,
//! which is why the claim is scoped to one database's life and not to one
//! `work_id`'s.
//!
//! A third durable fact is about the crash rather than the count. A
//! marker found on the disk by a process that did not write it makes the
//! state indeterminate, and that does not stop a second invocation — the
//! phase already does — it stops the *resolution*: a recovered process
//! may not sign a result for an invocation it cannot know it made.
//!
//! # Delivering the answer
//!
//! Signed events cross one authenticated result stream. The release marker
//! reserves delivery credit durably before its first plaintext prefix. The
//! client records the result only after verifying the complete terminal and
//! successful stream status; authenticated verification is durable before a
//! payment certificate leaves.
//!
//! A retry reads the retained spool and repeats the same release marker,
//! so delivery credit is debited once per job.
//!
//! # Paying for it
//!
//! [`PaidEndpoint::pay`] is the fourth exchange, and it is where the
//! private evidence meets the one number consensus settles. There is no
//! invoice call in front of it and no provider signature over a price:
//! the provider has already co-signed the authorization that fixes the
//! price and signed the result that earns it, so what a third signature
//! could add is nothing, and what it could disagree with is everything.
//!
//! The client derives the amount itself — its own credited total plus
//! the price its own authorization fixed — signs the certificate and the
//! binding that says what that certificate bought, and commits both
//! before either leaves the process, through the ledger that says this
//! job has not been paid for before.
//!
//! Then the provider commits the same pair before it acknowledges
//! anything, deriving the same amount from its own ledger, and that same
//! record is what retires the job's compute and delivery credit. There
//! is no moment at which this client is owed service for a payment the
//! provider's disk does not hold.
//!
//! # Closing
//!
//! Both endpoints sign a close start, retain its exact bytes before
//! they leave, and hand them to consensus until a finalized block says
//! the contest opened or the window they were signed for has passed.
//! It is symmetric because the deadlock is: a provider that stops
//! answering leaves the client's funded edge locked, and a client that
//! stops paying leaves the provider's earnings unspendable.
//!
//! What neither endpoint does here is wait. `advance_close` is one
//! step, and the caller that owns a clock is the one that repeats it.

mod observation;
use hellas_rpc::pb::work::Refusable;

pub(crate) use observation::OBSERVATION_POLL_MS;
use observation::Observation;
pub use observation::{
    OBSERVATION_MAX_AGE, OBSERVATION_POLL, OBSERVATION_SETUP_POLL, SourceHealth, certified_recent,
};

mod client_channel;
pub use client_channel::{ClientChannel, ClientService};

pub mod admission;
mod admitted;
pub use admitted::Admitted;
mod stream;
use admission::{AdmissionError, WorkAdmission, WorkPermit};
pub use stream::{
    PaidProgress, PaidResultStream, ProgressError, fetch_result_stream, grant_event_bytes,
    output_budget,
};

mod content;
use commonware_runtime::Clock as _;
use content::content_refusal;
use hellas_rpc::protocol::content::{decode_reference, encode_reference};
use hellas_rpc::{ContentId, ContentRef};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use crate::endpoint_lock::{EndpointGuard, EndpointLock, OwnedEndpointGuard};

use hellas_kernel::{
    Decode as _, LaneCert, Move, Secp256k1Signer, Secp256k1Verifier, Side, Sig, SigVerifier as _,
    StartId, Tx,
};
use hellas_wire::{StreamTransport, TransportContext, WireStatus};

use prost::Message as _;

use crate::model::setup::{ObservedChannel, ReadyChannel, StreamFrame, WorkSetupError};
use crate::model::work::encode_kernel;
use crate::model::work::{
    PaidWorkError, PaymentBindingV1, PrivateRecord, WorkAnchor, WorkAuthorization, WorkResult,
    WorkResultOutcome, delivery_request_digest, encode_transcript, next_payment,
    payment_binding_digest, result_digest, signing_hash, work_id,
};
use crate::work_close::{
    CatchUpError, CloseChannel, CloseError, CloseProgress, TxSink, advance_close, observe,
};

use crate::work_store::channel::UploadState;
use crate::work_store::{
    Channel, ChannelRecord, ChannelStateError, ChannelStore, JobPhase, JobState, PaidCertificate,
    SetupStateError, TerminalOutcome, WorkStoreError,
};
use hellas_auth::Digest;
use hellas_rpc::OutputEventEnvelope;
use hellas_rpc::observe::TARGET;
use hellas_rpc::pb::work::{
    AcceptWorkRequest, AcceptWorkResponse, AdmitCertificateRequest, AdmitCertificateResponse,
    StreamResultRequest, WorkAccepted, WorkPaid, WorkRefusalCode, WorkRefused,
    accept_work_response::Outcome, admit_certificate_response::Outcome as AdmitOutcome,
};
use hellas_rpc::protocol::invocation::{AdmissionFacts, PreparedInvocation};
use hellas_rpc::services::work::{WorkClientImpl, WorkHandler};

pub(super) struct ResultTranscript {
    result: Vec<u8>,
    provider_signature: Vec<u8>,
    transcript: Vec<u8>,
}

// ── Refusals ──────────────────────────────────────────────────────────

/// Why a provider did not accept a proposal.
///
/// Six answers, and the difference between them is what the caller may
/// do next: two are retryable unchanged, three are permanent for these
/// exact bytes, and one is permanent only while another job holds the
/// channel. A caller that cannot tell them apart either gives up on a
/// transient fault or retries an invalid proposal as a fresh paid job,
/// and the second of those is the expensive mistake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkRefusal {
    /// The provider cannot answer yet: it has not processed a finalized
    /// block it can admit work at, or the job it accepted has not
    /// finished. Retryable unchanged.
    NotReady,
    /// A deadline or the channel's admission horizon has passed.
    /// Permanent for these bytes; a fresh proposal may still be
    /// accepted.
    Expired,
    /// Not a well-formed proposal on this channel. Permanent, and never
    /// a reason to retry as a new paid job without changing it.
    Invalid,
    /// A different proposal already holds this key.
    Conflict,
    /// Well formed, and refused by the provider's own admission state:
    /// credit exhausted, an unallocated certificate gap, or a job
    /// already in flight.
    Declined,
    /// The provider could not make the state durable. Retryable, and
    /// nothing was released.
    Unavailable,
}

impl WorkRefusal {
    /// Returns the wire code for this refusal.
    #[must_use]
    pub const fn code(self) -> WorkRefusalCode {
        match self {
            Self::NotReady => WorkRefusalCode::NotReady,
            Self::Expired => WorkRefusalCode::Expired,
            Self::Invalid => WorkRefusalCode::Invalid,
            Self::Conflict => WorkRefusalCode::Conflict,
            Self::Declined => WorkRefusalCode::Declined,
            Self::Unavailable => WorkRefusalCode::Unavailable,
        }
    }

    /// Reads a refusal from its wire code.
    ///
    /// `WORK_REFUSAL_CODE_UNSPECIFIED` and every unassigned number
    /// return `None`: a refusal a peer cannot name is not a refusal this
    /// endpoint may act on, and proto3's open enums make the unassigned
    /// case reachable from any newer peer.
    #[must_use]
    pub const fn from_code(code: i32) -> Option<Self> {
        match code {
            c if c == WorkRefusalCode::NotReady as i32 => Some(Self::NotReady),
            c if c == WorkRefusalCode::Expired as i32 => Some(Self::Expired),
            c if c == WorkRefusalCode::Invalid as i32 => Some(Self::Invalid),
            c if c == WorkRefusalCode::Conflict as i32 => Some(Self::Conflict),
            c if c == WorkRefusalCode::Declined as i32 => Some(Self::Declined),
            c if c == WorkRefusalCode::Unavailable as i32 => Some(Self::Unavailable),
            _ => None,
        }
    }

    /// Whether retrying the identical request could succeed later.
    ///
    /// True only for the two faults that are about the provider's own
    /// progress. It says nothing about how long to wait, and nothing
    /// about whether the job's deadlines will still be met when the
    /// retry lands.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::NotReady | Self::Unavailable)
    }
}

impl core::fmt::Display for WorkRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotReady => "not ready",
            Self::Expired => "expired",
            Self::Invalid => "invalid",
            Self::Conflict => "conflict",
            Self::Declined => "declined",
            Self::Unavailable => "unavailable",
        })
    }
}

/// One refusal and the diagnostic text that goes with it.
///
/// The text is for an operator reading a log. Nothing decides on it, no
/// digest covers it, and no test asserts its wording.
pub(crate) struct Refusal {
    pub(crate) code: WorkRefusal,
    pub(crate) reason: String,
}

impl Refusal {
    pub(crate) fn new(code: WorkRefusal, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }

    fn invalid(reason: impl Into<String>) -> Self {
        Self::new(WorkRefusal::Invalid, reason)
    }
}

impl From<PaidWorkError> for Refusal {
    /// Only the acceptance deadline makes a record error a matter of
    /// timing. Everything else a record rule refuses is refused the same
    /// way at every height.
    fn from(error: PaidWorkError) -> Self {
        let code = match error {
            PaidWorkError::AcceptanceExpired { .. } => WorkRefusal::Expired,
            _ => WorkRefusal::Invalid,
        };
        Self::new(code, error.to_string())
    }
}

impl From<WorkSetupError> for Refusal {
    /// `check_signable` and `check_releasable` are the two producers on
    /// this path. `CursorBehind` is the provider's own lag.
    /// `HorizonPassed`, `TerminalUnreachable`, and `DeliveryUnreachable`
    /// are height-dependent and one-way: no later height makes any of
    /// them pass again. `OracleGraceTooShort` compares two carried
    /// deadlines to each other and to no height at all, so it is wrong
    /// rather than late — and its overflow sibling, which the same
    /// arithmetic raises, is wrong for the same reason.
    ///
    /// The rest belong to `check_ready`, which runs before an endpoint is
    /// built and never here. They are mapped so the match is total; no
    /// test reaches them, and none claims to.
    fn from(error: WorkSetupError) -> Self {
        let code = match error {
            WorkSetupError::CursorBehind { .. } => WorkRefusal::NotReady,
            WorkSetupError::HorizonPassed { .. } | WorkSetupError::DeliveryUnreachable { .. } => {
                WorkRefusal::Expired
            }
            WorkSetupError::Record(_) => WorkRefusal::Invalid,
            _ => WorkRefusal::Invalid,
        };
        Self::new(code, error.to_string())
    }
}

impl From<WorkStoreError> for Refusal {
    /// A store that will not take the record is the provider's own storage
    /// failing, and the proposal is untouched by it.
    fn from(error: WorkStoreError) -> Self {
        let code = match &error {
            WorkStoreError::Channel(channel) => channel_refusal(channel),
            WorkStoreError::Setup(SetupStateError::Expired) => WorkRefusal::Expired,
            WorkStoreError::Setup(_) => WorkRefusal::Invalid,
            _ => WorkRefusal::Unavailable,
        };
        Self::new(code, error.to_string())
    }
}

/// Maps one channel-state refusal onto the wire's six answers.
///
/// Accepting a proposal reaches four of these through its two commits,
/// and each has a test: a nested record rule, a bad client signature, a
/// job already in flight, and a nonce this channel has already spent.
///
/// `OverCredit` takes a channel's history rather than a request: it
/// bites once open reservations plus what earlier jobs lost reach a
/// limit. On the wire it is a decline, not a fault.
///
/// The rest belong to steps this phase does not carry — a result, a
/// payment, a cursor, a job whose ending is already on the disk — and
/// are mapped so the match is total, not because a proposal can produce
/// them.
const fn channel_refusal(error: &ChannelStateError) -> WorkRefusal {
    match error {
        ChannelStateError::Terminated { .. } | ChannelStateError::Conflict { .. } => {
            WorkRefusal::Conflict
        }
        ChannelStateError::WrongPhase { .. }
        | ChannelStateError::OverCredit { .. }
        | ChannelStateError::Closing { .. }
        | ChannelStateError::Indeterminate => WorkRefusal::Declined,
        ChannelStateError::AcceptanceLate { .. }
        | ChannelStateError::DispatchLate { .. }
        | ChannelStateError::ReceiptLate { .. }
        | ChannelStateError::PaymentLate { .. } => WorkRefusal::Expired,
        ChannelStateError::Record(_)
        | ChannelStateError::BadSignature { .. }
        | ChannelStateError::WrongRole { .. }
        | ChannelStateError::WrongChannel { .. }
        | ChannelStateError::StaleNonce { .. }
        | ChannelStateError::CursorBehind { .. }
        | ChannelStateError::CursorNotContiguous { .. }
        | ChannelStateError::MissingSettlement
        | ChannelStateError::Malformed => WorkRefusal::Invalid,
    }
}

// ── Endpoint construction ─────────────────────────────────────────────

/// Why an endpoint could not be built over this channel, store, and key
/// — or, for [`Self::NotAdmitting`], why one that was built admits no
/// new work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EndpointError {
    /// The background observer has not confirmed recent finalized progress.
    #[error("channel observation is stale; awaiting finalized progress")]
    ObservationStale,
    /// The store is another channel's.
    #[error("the store's channel is not the one this readiness decided")]
    WrongChannel,
    /// The signer does not hold the settlement key this endpoint signs
    /// with.
    #[error("the signer is not the settlement key for side {party:?}")]
    WrongKey {
        /// Which party the endpoint signs as.
        party: Side,
    },
    /// No readiness decision is held, so this channel admits no new
    /// work. Its close duties are unaffected: they are the reason the
    /// channel is mounted at all.
    #[error("this channel holds no readiness decision, and admits no new work")]
    NotAdmitting,
    /// A handler panicked while holding the endpoint.
    #[error("the endpoint lock is poisoned")]
    Poisoned,
    /// The last write was interrupted, and what it saved could not be read.
    #[error("the channel could not be read again after an interrupted write")]
    Unsettled,
    /// Another lifecycle step currently owns this endpoint.
    #[error("another lifecycle step is still catching this endpoint up")]
    CatchingUp,
}

/// Checks that a store, a readiness decision, and a signing key are
/// three views of the same half of the same channel.
///
/// All four disagreements are configuration mistakes rather than peer
/// behaviour, and every one of them would otherwise surface much later
/// as a signature nobody can verify or a payment bounded by the wrong
/// capacity.
fn bind(
    ready: &ReadyChannel,
    store: &ChannelStore,
    signer: &Secp256k1Signer,
) -> Result<(), EndpointError> {
    let state = store.state();
    if state.channel() != ready.channel() {
        return Err(EndpointError::WrongChannel);
    }
    bind_store(store, signer)
}

/// Checks that a store and a signing key are two views of the same half
/// of the same channel.
///
/// The two disagreements a readiness decision has nothing to say about.
/// A store carries the channel and the role it was opened at, so these
/// are answerable without one — which is what lets a close capability be
/// built for a channel no readiness decision could be made for.
fn bind_store(store: &ChannelStore, signer: &Secp256k1Signer) -> Result<(), EndpointError> {
    let state = store.state();
    let party = state.channel().signer(state.side());
    if signer.party_key() != party {
        return Err(EndpointError::WrongKey {
            party: state.side(),
        });
    }
    Ok(())
}

// ── The provider ──────────────────────────────────────────────────────

/// Drives settlement for the store's local side even after admission closes.
#[derive(Debug)]
pub struct CloseEndpoint {
    store: ChannelStore,
    signer: Secp256k1Signer,
}

/// A local channel can accept work and purchase work against the same two-lane channel.
#[derive(Debug)]
pub struct PaidEndpoint {
    store: ChannelStore,
    signer: Secp256k1Signer,
    ready: Option<ReadyChannel>,
    observation: Observation,
    // Outgoing acknowledgements are volatile. Reopening replays the last certificate.
    acknowledged_cumulative: u64,
    accepting: bool,
}

impl CloseEndpoint {
    /// Binds the store to the local side's settlement key.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] if the key does not belong to this side.
    pub fn new(store: ChannelStore, signer: Secp256k1Signer) -> Result<Self, EndpointError> {
        bind_store(&store, &signer)?;
        Ok(Self { store, signer })
    }

    /// Returns what this endpoint durably knows.
    #[must_use]
    pub const fn state(&self) -> &Channel {
        self.store.state()
    }
}

impl PaidEndpoint {
    /// Builds the provider endpoint for one ready channel.
    ///
    /// # Errors
    ///
    /// [`EndpointError`] when the store, the readiness decision, and the
    /// key are not all the provider's view of the same channel.
    pub fn new(
        ready: ReadyChannel,
        store: ChannelStore,
        signer: Secp256k1Signer,
        now: SystemTime,
    ) -> Result<Self, EndpointError> {
        bind(&ready, &store, &signer)?;
        let observation = Observation::initially_ready(
            ready.finalized_height(),
            ready.certified_at_ms(),
            store.state().cursor().0,
            now,
        );
        Ok(Self {
            store,
            signer,
            ready: Some(ready),
            observation,
            acknowledged_cumulative: 0,
            accepting: true,
        })
    }

    /// Wraps a close half as an endpoint that admits no new work.
    ///
    /// Private, because a caller wanting exactly this already has it:
    /// [`CloseEndpoint`] is the close capability, whole. This is what
    /// [`WorkService::close_only`] serves it behind, where one type has
    /// to carry both halves because one handler answers the wire.
    fn close_only(close: CloseEndpoint) -> Self {
        Self {
            observation: Observation::after(Some(close.state().cursor().0)),
            store: close.store,
            signer: close.signer,
            ready: None,
            acknowledged_cumulative: 0,
            accepting: true,
        }
    }

    fn stop_work(&mut self) {
        let height = self.state().cursor().0;
        self.ready = None;
        self.observation.reject(height);
    }

    fn admitting(&self, now: SystemTime) -> Result<&ReadyChannel, EndpointError> {
        let ready = self.ready.as_ref().ok_or(EndpointError::NotAdmitting)?;
        ready
            .check_caught_up(self.state().cursor().0)
            .map_err(|_| EndpointError::CatchingUp)?;
        self.observation.check(now)?;
        Ok(ready)
    }

    fn require_observer(&mut self) {
        self.observation.require_driver();
    }

    /// Returns what this endpoint durably knows.
    #[must_use]
    pub const fn state(&self) -> &Channel {
        self.store.state()
    }

    fn authenticate_proposal(
        &self,
        request: &AcceptWorkRequest,
    ) -> Result<(WorkAuthorization, Sig, Digest), Refusal> {
        if !request
            .route
            .as_ref()
            .is_some_and(|r| r.selects_payment(self.state().channel().id()))
        {
            return Err(Refusal::invalid(
                "the route does not select this payment channel",
            ));
        }
        let authorization = <WorkAuthorization as PrivateRecord>::decode(&request.authorization)?;
        if authorization.channel_id != self.state().channel().id()
            || authorization.worker != self.state().side()
        {
            return Err(Refusal::invalid("the authorization names another channel"));
        }
        let client_signature = signature(&request.client_signature)
            .ok_or_else(|| Refusal::invalid("the client signature is not 64 bytes"))?;
        let channel = self.state().channel();
        let work_id = work_id(channel, &authorization);
        if !Secp256k1Verifier::new().verify_sig(
            client_signature,
            channel.signer(authorization.worker.other()),
            channel.job_consent(work_id, authorization.worker.other()),
        ) {
            return Err(Refusal::invalid(
                "the client signature does not authorize this proposal",
            ));
        }
        Ok((authorization, client_signature, work_id))
    }

    fn prior_acceptance(
        &self,
        authorization: &WorkAuthorization,
        work_id: Digest,
    ) -> Result<Option<Sig>, Refusal> {
        // A question already answered is answered again, with the same
        // bytes and without re-deciding it. The deadlines are not
        // rechecked here on purpose: this co-signature is already
        // durable and already the client's, and a height that has passed
        // since cannot unsay it.
        if let Some(retained) = self.retained_signature(work_id) {
            return Ok(Some(retained));
        }
        if let Some(terminal) = self.state().terminal_by_id(work_id) {
            return Err(Refusal::new(
                WorkRefusal::Conflict,
                format!("the job ended permanently as {}", terminal.outcome.name()),
            ));
        }
        let (finalized_height, _) = self.state().cursor();
        let acceptance = self
            .state()
            .channel()
            .deadlines(authorization)?
            .acceptance
            .get();
        if finalized_height > acceptance {
            return Err(PaidWorkError::AcceptanceExpired {
                height: finalized_height,
                deadline: acceptance,
            }
            .into());
        }
        Ok(None)
    }

    async fn decide(
        &mut self,
        request: &AcceptWorkRequest,
        execution: Option<AcceptExecution>,
        ready: Result<ReadyChannel, Refusal>,
        proposal: (WorkAuthorization, Sig, Digest),
    ) -> Result<(Digest, Sig), Refusal> {
        let (authorization, client_signature, work_id) = proposal;
        if let Some(retained) = self.prior_acceptance(&authorization, work_id)? {
            return Ok((work_id, retained));
        }
        if !self.accepting {
            return Err(Refusal::new(WorkRefusal::NotReady, "provider is draining"));
        }
        let ready = ready?;
        if self.state().is_closing() {
            return Err(Refusal::new(WorkRefusal::Declined, "channel is closing"));
        }
        let (cursor_height, _) = self.state().cursor();
        ready.check_caught_up(cursor_height)?;
        let policy = ready.invocation_policy();
        crate::job::check_authorization(
            ready.channel(),
            &authorization,
            policy,
            ready.fixed_price(),
            cursor_height,
        )?;
        let reference = decode_reference(&request.prepared_input)
            .ok_or_else(|| Refusal::invalid("prepared input must be a content reference"))?;
        if reference != crate::model::work::rpc_content(authorization.input_content) {
            return Err(Refusal::invalid(
                "input reference differs from the signed proposal",
            ));
        }
        let prepared_input = self.store.read_content(work_id, reference).await?;
        let bundle = PreparedInvocation::from_canonical_bytes(
            &prepared_input,
            crate::content::MAX_CONTENT_BYTES,
        )
        .map_err(|error| Refusal::invalid(error.to_string()))?;
        let facts = crate::job::check_paid_input(ready.channel(), &authorization, policy, &bundle)?;
        if facts.fetch().is_some() {
            output_budget(facts, None).map_err(|error| Refusal::invalid(error.to_string()))?;
        }

        let manifest = bundle.manifest();
        let (store, scope) = self.store.invocation_content(work_id)?;
        let objects = crate::content::work_closure(
            &store,
            &scope,
            policy,
            manifest,
            crate::model::work::rpc_content(authorization.input_content),
        )
        .await
        .map_err(content_refusal)?;
        store
            .require_complete(&scope, Some(objects))
            .await
            .map_err(content_refusal)?;
        // Reserve the exact backend before either acceptance frame. The returned
        // execution owner is transferred while this writer is still held.
        let accepted = execution
            .map(|prepare| {
                prepare(
                    &bundle,
                    hellas_auth::PublicKey::Secp256k1(
                        ready
                            .channel()
                            .signer(authorization.worker.other())
                            .to_bytes(),
                    ),
                    ready.clone(),
                )
            })
            .transpose()
            .map_err(|error| Refusal::new(WorkRefusal::Declined, error.to_string()))?;
        if authorization.retention.should_retain() {
            self.store
                .reserve_retained(work_id, facts.max_spool_bytes)
                .await?;
        }
        if self
            .state()
            .job_by_id(work_id)
            .is_some_and(|job| job.prepared_input().is_empty())
        {
            self.store.reattach_input(work_id, prepared_input.clone())?;
        }
        // The client's signature, its bundle, and the credit this job
        // costs, on the disk before a co-signature exists to leak.
        self.store
            .commit(
                ChannelRecord::JobProposed {
                    authorization,
                    client_signature,
                    prepared_input: prepared_input.clone(),
                },
                &Secp256k1Verifier::new(),
            )
            .await?;

        let signature = self.signer.sign(
            self.state()
                .channel()
                .job_consent(work_id, authorization.worker),
        );
        self.store
            .commit(
                ChannelRecord::JobAccepted {
                    work_id,
                    provider_signature: signature,
                },
                &Secp256k1Verifier::new(),
            )
            .await?;
        if let hellas_store::content::LocalStore::Job(job) = &store {
            job.store()
                .accept_work(&scope)
                .await
                .map_err(content_refusal)?;
        }
        if let Some(accepted) = accepted {
            accepted(work_id);
        }
        Ok((work_id, signature))
    }

    /// Returns this endpoint's co-signature over `work_id`, if it has
    /// already given one.
    fn retained_signature(&self, work_id: Digest) -> Option<Sig> {
        self.state()
            .job_by_id(work_id)
            .and_then(JobState::provider_signature)
    }

    /// Decides whether the backend may be invoked for `work_id`, and
    /// makes that decision durable before it is returned.
    ///
    /// [`RunAdmission::Invoke`] is returned only when the job was
    /// accepted and not yet running, and only after the running marker
    /// is on the disk — so a crash between the marker and the answer
    /// costs the invocation, never a second one. Every other phase past
    /// acceptance answers with what it already is: a job this process is
    /// running, a job whose result is already signed, or a job whose
    /// marker was found by a process that did not write it. A job that
    /// was never co-signed is refused rather than answered. A job whose
    /// input a metadata-only store no longer holds is
    /// [`RunAdmission::Indeterminate`]: it must not be executed again.
    ///
    /// `ready` is a *fresh* readiness decision, and the freshness is the
    /// caller's to owe in exactly the sense [`ReadyChannel`] already
    /// documents: nothing on that type re-reads the chain, so a
    /// contest opened after it was built is invisible here. What is
    /// checked is that it is this endpoint's own channel, at this
    /// endpoint's own policy, that the channel still admits work at all,
    /// and that the margins the policy measured still fit before the
    /// terminal deadline — all at the height this endpoint has processed
    /// finalized blocks through, not at the height the readiness was
    /// decided at.
    ///
    /// The authorization binds the exact request, manifest and input bytes.
    /// Retained content is recovered and verified from the content store;
    /// ephemeral content must still be present in this process's RAM.
    ///
    /// # Errors
    ///
    /// [`RunError::NoSuchJob`] when no open job carries this
    /// `work_id`, [`RunError::NotAccepted`] before the co-signature
    /// exists, [`RunError::Endpoint`] when `ready` is not this
    /// endpoint's channel, [`RunError::Policy`] when it carries another
    /// execution policy, [`RunError::Setup`] when the deadlines can no
    /// longer be met, [`RunError::Record`] when the stored bundle does
    /// not parse, and [`RunError::Store`] when the marker cannot be
    /// made durable.
    pub async fn begin_run(
        &mut self,
        work_id: Digest,
        ready: &ReadyChannel,
        now: SystemTime,
    ) -> Result<RunAdmission, RunError> {
        let job = self.state().job_by_id(work_id).ok_or(RunError::NoSuchJob)?;
        // A signed result exists in exactly the three phases past it, so
        // this is the phase test as well as the answer.
        if let Some((result, signature)) = job.result() {
            return Ok(RunAdmission::Ready {
                result: Box::new(*result),
                signature: *signature,
            });
        }
        match job.phase() {
            JobPhase::Running | JobPhase::Streaming
                if self.state().job_is_indeterminate(work_id) =>
            {
                return Ok(RunAdmission::Indeterminate);
            }
            JobPhase::Running | JobPhase::Streaming => return Ok(RunAdmission::Running),
            JobPhase::Accepted => {}
            phase => return Err(RunError::NotAccepted { phase }),
        }

        bind(ready, &self.store, &self.signer)?;
        let admitting = self.admitting(now)?;
        if ready.invocation_policy() != admitting.invocation_policy()
            || ready.fixed_price() != admitting.fixed_price()
        {
            return Err(RunError::Policy);
        }
        let (cursor_height, _) = self.state().cursor();
        let authorization = *job.authorization();
        // The same arithmetic the co-signature was made under, asked
        // again at the height dispatch is happening at. It is the same
        // question both times — can the measured dispatch and delivery
        // margins still fit before the terminal deadline — so it is not
        // spelled a second way here.
        ready.check_caught_up(cursor_height)?;

        self.store.load_retained_content(work_id).await?;
        let job = self.state().job_by_id(work_id).ok_or(RunError::NoSuchJob)?;
        if job.prepared_input().is_empty() {
            return Ok(RunAdmission::Indeterminate);
        }
        let bundle = PreparedInvocation::from_canonical_bytes(
            job.prepared_input(),
            crate::content::MAX_CONTENT_BYTES,
        )
        .map_err(PaidWorkError::from)?;
        let facts = if let Some(selection) = job.selection {
            ready
                .invocation_policy()
                .accepted_fetch(&bundle, selection)
                .map_err(PaidWorkError::from)?
        } else {
            crate::job::check_paid_input(
                ready.channel(),
                &authorization,
                ready.invocation_policy(),
                &bundle,
            )?
        };
        let content = self.store.invocation_content(work_id)?;
        let admission = RunAdmission::Invoke(Box::new(
            Admitted::checked(
                bundle,
                ready.invocation_policy(),
                facts,
                content,
                WorkAdmission::payment(hellas_auth::PublicKey::Secp256k1(
                    ready
                        .channel()
                        .signer(authorization.worker.other())
                        .to_bytes(),
                )),
            )
            .map_err(RunError::Backend)?,
        ));

        self.store
            .commit(
                ChannelRecord::JobRunning { work_id },
                &Secp256k1Verifier::new(),
            )
            .await?;
        Ok(admission)
    }

    /// Signs the result of the transcript this job's invocation
    /// produced, and returns it only once it is on the disk.
    ///
    /// The transcript is the provider's own: [`crate::job::paid_terminal_result`] refuses
    /// events that are not one verified chain for this authorization's
    /// request under the channel's provider key, and the store refuses
    /// the record unless the job is running, is not indeterminate, and
    /// the result names it. Nothing here accepts a commitment chosen by
    /// anyone else, because nothing here takes one.
    ///
    /// # Errors
    ///
    /// [`RunError::NoSuchJob`] when no open job carries this `work_id`,
    /// [`RunError::Transcript`] when the events are not this job's
    /// terminal transcript, [`RunError::Record`] when the transcript is
    /// larger than the signed policy's spool or the delivery it would
    /// become is larger than the signed frame, and [`RunError::Store`]
    /// when the store refuses the record — which is what it does for a
    /// job that is not running, or one left indeterminate by a crash.
    pub async fn record_result(
        &mut self,
        work_id: Digest,
        transcript: &[OutputEventEnvelope],
    ) -> Result<(WorkResult, Sig), RunError> {
        self.store.load_retained_content(work_id).await?;
        let job = self.state().job_by_id(work_id).ok_or(RunError::NoSuchJob)?;
        let authorization = *job.authorization();
        let input = PreparedInvocation::from_canonical_bytes(
            job.prepared_input(),
            crate::content::MAX_CONTENT_BYTES,
        )
        .map_err(|e| RunError::Transcript(e.into()))?;
        let ready = self
            .ready
            .as_ref()
            .ok_or(EndpointError::NotAdmitting)?
            .clone();
        // The last fresh readiness, deliberately not `admitting()`: a result
        // signature commits nothing the payment path does not gate on its
        // own freshness check, and refusing here would discard completed
        // upstream work that the client may still pay for. Release and
        // payment still require a fresh observation.
        let channel = ready.channel();
        let (policy, facts) = self.state().accepted_facts(job, &input)?;
        let (result, _) = crate::job::paid_admitted_result(
            &crate::job::WorkContext::paid(channel, authorization.worker),
            work_id,
            &policy,
            &input,
            transcript,
            facts,
        )
        .map_err(RunError::Transcript)?;
        let spool = encode_transcript(transcript).map_err(RunError::Transcript)?;
        let signature = self
            .signer
            .sign(signing_hash(result_digest(channel, &result)));
        let delivered = ResultTranscript {
            result: result.encode(),
            provider_signature: signature.as_bytes().to_vec(),
            transcript: Vec::new(),
        };
        for frame in stream::result_frames(&delivered, transcript, facts.max_encoded_result_frame) {
            let frame = frame?;
            if frame.encoded_len() as u64
                > u64::from(facts.max_encoded_result_frame)
                    .min(hellas_wire::frame::MAX_FRAME_BYTES as u64)
            {
                return Err(RunError::Record(PaidWorkError::OverEnvelope {
                    field: "encoded result frame",
                    actual: frame.encoded_len() as u64,
                    limit: u64::from(facts.max_encoded_result_frame),
                }));
            }
        }
        self.store
            .commit(
                ChannelRecord::JobResult {
                    work_id,
                    result,
                    provider_signature: signature,
                    transcript: spool.into(),
                },
                &Secp256k1Verifier::new(),
            )
            .await?;
        Ok((result, signature))
    }

    /// Authenticate and durably authorize release without copying the result.
    /// Every streamed frame rechecks this endpoint's current readiness.
    async fn reserve_ready_release(
        &mut self,
        request: &StreamResultRequest,
        exporter: &[u8; 32],
        frame: StreamFrame,
        now: SystemTime,
    ) -> Result<Digest, DeliverError> {
        if !request
            .route
            .as_ref()
            .is_some_and(|r| r.selects_payment(self.state().channel().id()))
        {
            return Err(DeliverError::Malformed("channel route"));
        }
        let work_id = work_id_bytes(&request.work_id).ok_or(DeliverError::Malformed("work id"))?;
        let signature = signature(&request.client_signature)
            .ok_or(DeliverError::Malformed("client signature"))?;
        let channel = self.state().channel();
        // Who is asking, on this connection. A `work_id` says which job;
        // it says nothing about who may be handed it, and it travels —
        // so without this the plaintext goes to whoever learned one, and
        // the debit for it lands on the client that never asked.
        if !Secp256k1Verifier::new().verify_sig(
            signature,
            channel.signer(self.state().side().other()),
            signing_hash(delivery_request_digest(channel, work_id, exporter)),
        ) {
            return Err(DeliverError::Unbound);
        }
        let job = self.state().job_by_id(work_id).ok_or_else(|| {
            self.state()
                .terminal_by_id(work_id)
                .map_or(DeliverError::NoSuchJob, |terminal| {
                    DeliverError::Terminated {
                        outcome: terminal.outcome.name(),
                    }
                })
        })?;
        if self.state().is_closing() {
            return Err(EndpointError::NotAdmitting.into());
        }
        let ready = self.admitting(now)?.clone();
        if job.result().is_none() {
            return Err(DeliverError::NoResult { phase: job.phase() });
        }
        let terminal_deadline = ready
            .channel()
            .deadlines(job.authorization())?
            .terminal
            .get();

        bind(&ready, &self.store, &self.signer)?;
        let (cursor_height, _) = self.state().cursor();
        ready.check_releasable(cursor_height, terminal_deadline, frame)?;

        self.store
            .commit(
                ChannelRecord::PlaintextReleased { work_id },
                &Secp256k1Verifier::new(),
            )
            .await?;
        Ok(work_id)
    }

    /// Admits one client payment, and returns what it credited only once
    /// that is on the disk.
    ///
    /// The record it commits is the one that retires this job's compute
    /// and delivery credit, so the credit is released in the same fsync
    /// that admits the certificate, and both happen before the caller
    /// has an answer to acknowledge with. A crash before the commit
    /// releases nothing and credits nothing: the client re-sends the
    /// bytes its own store retained. A crash after it leaves the
    /// payment durable, and the re-send is recognised as the same
    /// payment and answered with the same number.
    ///
    /// A valid certificate is durable before the worker answers. A fresh open
    /// channel can acknowledge it immediately. If an outstanding signed close
    /// could omit it, the worker waits for finalized coverage. Once the raise
    /// window closes, both parties can still include it in an Agreed close.
    ///
    /// # Errors
    ///
    /// [`PaymentError::Malformed`] when a field is not the record or
    /// signature it must be, [`PaymentError::Record`] when the
    /// certificate does not decode, and [`PaymentError::Store`] for
    /// every rule the store applies — the client's two signatures, the
    /// binding and certificate against the ledger, and the phase this
    /// job is in.
    pub async fn admit(
        &mut self,
        request: &AdmitCertificateRequest,
        now: SystemTime,
    ) -> Result<u64, PaymentError> {
        if !request
            .route
            .as_ref()
            .is_some_and(|r| r.selects_payment(self.state().channel().id()))
        {
            return Err(PaymentError::Malformed("channel route"));
        }
        let certificate = earned_certificate(&request.certificate)
            .ok_or(PaymentError::Malformed("certificate"))?;
        let binding = PaymentBindingV1::decode(&request.binding)?;
        let work_id = binding.work_id;
        let binding_signature = signature(&request.binding_signature)
            .ok_or(PaymentError::Malformed("binding signature"))?;
        let certificate_signature = signature(&request.certificate_signature)
            .ok_or(PaymentError::Malformed("certificate signature"))?;

        let defer = if self.state().pending().is_some() {
            !self.observation.recent_at(self.state().cursor().0, now)
        } else {
            self.observation.check(now).is_err()
        };

        let signed_result = self
            .state()
            .job_by_id(work_id)
            .and_then(|job| job.result().copied())
            .or_else(|| {
                self.state()
                    .terminal_by_id(work_id)
                    .and_then(|terminal| match &terminal.outcome {
                        TerminalOutcome::Certified { signed_result, .. } => Some(**signed_result),
                        _ => None,
                    })
            })
            .ok_or_else(|| {
                WorkStoreError::Channel(
                    if let Some(terminal) = self.state().terminal_by_id(work_id) {
                        ChannelStateError::Terminated {
                            step: "crediting a payment",
                            outcome: terminal.outcome.name(),
                        }
                    } else if let Some(job) = self.state().job_by_id(work_id) {
                        ChannelStateError::WrongPhase {
                            step: "crediting a payment",
                            phase: job.phase().name(),
                        }
                    } else {
                        ChannelStateError::WrongChannel {
                            field: "binding work_id",
                        }
                    },
                )
            })?;
        let outcome = TerminalOutcome::Certified {
            signed_result: Box::new(signed_result),
            certificate,
            binding: Box::new(binding),
            binding_signature,
            certificate_signature,
        };
        let record = if defer {
            ChannelRecord::ReceiptRetained { work_id, outcome }
        } else {
            ChannelRecord::JobTerminated { work_id, outcome }
        };
        let state = self.store.commit(record, &Secp256k1Verifier::new()).await?;
        let cumulative = certificate.cumulative;
        if let Some(crate::work_store::ReceiptSettlement::SettledShort { paid, shortfall }) =
            state.receipt_settlement(work_id)
        {
            Err(PaymentError::SettledShort {
                cumulative,
                paid,
                shortfall,
            })
        } else if state.receipt_settlement(work_id)
            == Some(crate::work_store::ReceiptSettlement::Unverifiable)
        {
            Err(PaymentError::SettlementUnverifiable { cumulative })
        } else if state.edge_consumed().is_some() && state.settlement().is_none() {
            Err(PaymentError::AwaitingConfirmation { cumulative })
        } else if cumulative <= state.ledger(certificate.payer).credited_cumulative() {
            Ok(cumulative)
        } else if state.pending().is_some_and(|record| {
            !record.can_raise(
                hellas_kernel::BlockHeight::new(state.cursor().0),
                state.channel().payment_terms().timing.response,
            )
        }) {
            Err(PaymentError::CooperativeOnly { cumulative })
        } else {
            Err(PaymentError::AwaitingConfirmation { cumulative })
        }
    }

    /// Ends the open job as this provider's own failure.
    ///
    /// A provider or backend failure releases the job's reservation.
    ///
    /// # Errors
    ///
    /// [`RunError::NoSuchJob`] when no open job carries this `work_id`,
    /// and [`RunError::Store`] when the ending cannot be made durable.
    pub async fn end_run(&mut self, work_id: Digest) -> Result<(), RunError> {
        self.state().job_by_id(work_id).ok_or(RunError::NoSuchJob)?;
        self.store
            .commit(
                ChannelRecord::JobTerminated {
                    work_id,
                    outcome: TerminalOutcome::Failed {
                        code: PROVIDER_FAULT_CODE,
                    },
                },
                &Secp256k1Verifier::new(),
            )
            .await?;
        Ok(())
    }
}

/// The failure code a provider records when it ends its own job — a
/// backend fault or a transcript that is not this job's. There is one
/// because [`PaidEndpoint::end_run`] is the one provider-chosen
/// ending, and it is always the provider's own side going wrong.
const PROVIDER_FAULT_CODE: u32 = 1;

/// The failure code a provider records when it ends a job whose signed
/// result is a failure, once that result has been released. A failed result
/// can never be paid for, so holding the job open to its payment deadline
/// would only keep its price reserved.
const FAILED_RESULT_CODE: u32 = 2;

impl PaidEndpoint {
    /// Ends a job whose released result is a signed failure. Any other job
    /// is left as it is: a successful result is owed its payment, and an
    /// unreleased one its delivery.
    async fn end_failed_delivery(&mut self, work_id: Digest) -> Result<(), WorkStoreError> {
        let failed = self.state().job_by_id(work_id).is_some_and(|job| {
            job.phase() == JobPhase::Delivered
                && job
                    .result()
                    .is_some_and(|(result, _)| result.outcome == WorkResultOutcome::Failed)
        });
        if failed {
            self.store
                .commit(
                    ChannelRecord::JobTerminated {
                        work_id,
                        outcome: TerminalOutcome::Failed {
                            code: FAILED_RESULT_CODE,
                        },
                    },
                    &Secp256k1Verifier::new(),
                )
                .await?;
        }
        Ok(())
    }
}

// ── Settling on chain ─────────────────────────────────────────────────

impl CloseEndpoint {
    /// Applies one certified read of this channel, received at `now`.
    ///
    /// # Errors
    ///
    /// [`WorkStoreError`] when the read is behind the cursor or a record
    /// it implies is refused.
    pub async fn observe(
        &mut self,
        observed: &ObservedChannel<'_>,
        now: SystemTime,
    ) -> Result<&Channel, WorkStoreError> {
        observe(&mut self.store, observed, &Secp256k1Verifier::new(), now).await?;
        Ok(self.store.state())
    }

    /// Drains outstanding payer jobs and persists a Start for both lane balances.
    /// A retry returns identical bytes until the signed inclusion window expires.
    /// A certificate received after signing remains in the store.
    ///
    /// # Errors
    ///
    /// Returns [`CloseError::Draining`] while payer obligations remain unresolved.
    pub async fn prepare_close(&mut self) -> Result<Move, CloseError> {
        crate::work_close::prepare_start(&mut self.store, &self.signer).await
    }

    /// Applies one certified read, resubmits this endpoint's retained
    /// close start if it has not landed, and answers a contest opened
    /// below what it holds.
    ///
    /// # Errors
    ///
    /// [`CatchUpError`] when the store refuses the read or the sink
    /// will not take the transaction.
    pub async fn advance_close<T>(
        &mut self,
        observed: &ObservedChannel<'_>,
        sink: &T,
        now: SystemTime,
    ) -> Result<CloseProgress, CatchUpError>
    where
        T: TxSink + ?Sized,
    {
        advance_close(observed, sink, self, &Secp256k1Verifier::new(), now).await
    }

    /// Fixes this endpoint's answer to `start_id` on the disk and
    /// returns the transaction that carries it.
    ///
    /// Durable before broadcast: the record is what refuses a second,
    /// different answer to this contest, and a record the state already
    /// holds is not written twice — so a resubmission after a failed
    /// hand-off costs no fsync and sends the same bytes.
    async fn fix_close_answer(&mut self, id: StartId) -> Result<Option<Tx>, WorkStoreError> {
        crate::work_close::answer(&mut self.store, &self.signer, id).await
    }
    pub fn contested_close(&self, observed: &ObservedChannel<'_>) -> Result<Tx, CloseError> {
        crate::work_close::contested_close(
            self.state().channel(),
            observed.payment.ok_or(CloseError::NoContest)?,
            observed.record.ok_or(CloseError::NoContest)?,
            observed.height,
        )
    }
    pub async fn respond_to_close(
        &mut self,
        observed: &ObservedChannel<'_>,
        now: SystemTime,
    ) -> Result<Tx, CloseError> {
        self.observe(observed, now).await?;
        self.fix_close_answer(observed.record.ok_or(CloseError::NoContest)?.start_id)
            .await?
            .ok_or(CloseError::NoContest)
    }
}

impl PaidEndpoint {
    pub async fn agree_close(
        &mut self,
        peer: Option<&crate::work_close::AgreedConsent>,
    ) -> Result<crate::work_close::AgreedConsent, CloseError> {
        crate::work_close::prepare_agreed(&mut self.store, &self.signer, peer).await
    }

    pub fn contested_close(&self, observed: &ObservedChannel<'_>) -> Result<Tx, CloseError> {
        crate::work_close::contested_close(
            self.state().channel(),
            observed.payment.ok_or(CloseError::NoContest)?,
            observed.record.ok_or(CloseError::NoContest)?,
            observed.height,
        )
    }
    pub async fn respond_to_close(
        &mut self,
        observed: &ObservedChannel<'_>,
        now: SystemTime,
    ) -> Result<Tx, CloseError> {
        self.observe(observed, now).await?;
        crate::work_close::answer(
            &mut self.store,
            &self.signer,
            observed.record.ok_or(CloseError::NoContest)?.start_id,
        )
        .await?
        .ok_or(CloseError::NoContest)
    }
}
impl CloseChannel for CloseEndpoint {
    async fn store(&mut self) -> Result<impl DerefMut<Target = ChannelStore> + Send, CatchUpError> {
        Ok(&mut self.store)
    }

    async fn fix_answer(&mut self, start_id: StartId) -> Result<Option<Tx>, CatchUpError> {
        Ok(self.fix_close_answer(start_id).await?)
    }
}

impl PaidEndpoint {
    async fn settle(&mut self) -> Result<(), EndpointError> {
        self.store.settle().await.map_err(|error| {
            tracing::warn!(%error, "an interrupted write could not be read back");
            EndpointError::Unsettled
        })
    }
}

impl CloseChannel for PaidEndpoint {
    async fn store(&mut self) -> Result<impl DerefMut<Target = ChannelStore> + Send, CatchUpError> {
        Ok(&mut self.store)
    }
    async fn fix_answer(&mut self, id: StartId) -> Result<Option<Tx>, CatchUpError> {
        Ok(crate::work_close::answer(&mut self.store, &self.signer, id).await?)
    }
}

impl PaidEndpoint {
    /// Release a locally owned channel after its observer and requests stop.
    pub async fn close(&mut self) -> Result<(), WorkStoreError> {
        self.accepting = false;
        self.stop_work();
        self.store.close().await
    }

    fn note_advance(&mut self, observed: &ObservedChannel<'_>, now: SystemTime) {
        if observed.height > self.state().cursor().0 {
            self.observation
                .saw_height(observed.height, observed.certified_at_ms, now);
        }
    }

    /// Applies one certified read of this channel, received at `now`.
    ///
    /// # Errors
    ///
    /// [`WorkStoreError`] when the read is behind the cursor or a record
    /// it implies is refused.
    pub async fn observe(
        &mut self,
        observed: &ObservedChannel<'_>,
        now: SystemTime,
    ) -> Result<&Channel, WorkStoreError> {
        self.note_advance(observed, now);
        observe(&mut self.store, observed, &Secp256k1Verifier::new(), now).await?;
        Ok(self.store.state())
    }

    /// Records the first certified read that proves the edge consumed, and
    /// returns the blocks its Close lies between.
    ///
    /// # Errors
    ///
    /// [`WorkStoreError`] when the read shows the edge or is behind the cursor.
    pub async fn observe_absence(
        &mut self,
        read: &ObservedChannel<'_>,
    ) -> Result<crate::work_store::EdgeConsumed, WorkStoreError> {
        let edge = self.state().channel().edge();
        crate::work_close::observe_absence(&mut self.store, edge, read, &Secp256k1Verifier::new())
            .await
    }
}

// ── Running an accepted job ───────────────────────────────────────────

/// A backend failure preserves its cause for the operator. Wire adapters decide
/// which details can be disclosed to the caller.
#[derive(Debug, thiserror::Error)]
#[error("the execution backend failed: {0}")]
pub struct BackendFault(#[source] Box<dyn std::error::Error + Send + Sync>);

impl BackendFault {
    pub fn caused_by(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self(Box::new(error))
    }
}
impl From<AdmissionError> for BackendFault {
    fn from(error: AdmissionError) -> Self {
        Self::caused_by(error)
    }
}

/// One application-neutral invocation seam after funding and resource admission.
pub trait WorkBackend: Sync {
    fn try_admit(
        &self,
        backend: &admission::BackendKey,
        caller: hellas_auth::PublicKey,
    ) -> Result<WorkPermit, BackendFault>;
    fn execute(
        &self,
        input: Admitted<PreparedInvocation>,
    ) -> impl core::future::Future<Output = Result<Vec<OutputEventEnvelope>, BackendFault>> + Send;
    /// Publishes every event but the terminal one as progress. Backends that
    /// produce events as they run publish each as it arrives instead.
    fn execute_stream(
        &self,
        input: Admitted<PreparedInvocation>,
        progress: PaidProgress,
    ) -> impl core::future::Future<Output = Result<Vec<OutputEventEnvelope>, BackendFault>> + Send
    {
        async move {
            let events = self.execute(input).await?;
            for event in &events[..events.len().saturating_sub(1)] {
                progress(event.clone())?;
            }
            Ok(events)
        }
    }
}

/// The one execution core: classify `input` under `policy`, then run it on
/// `backend`. A grant service, and local execution, add only their funding
/// admission and transport around it.
pub async fn run_admitted<B: WorkBackend>(
    backend: &B,
    input: PreparedInvocation,
    policy: &hellas_rpc::protocol::invocation::InvocationPolicy,
    facts: hellas_rpc::protocol::invocation::AdmissionFacts,
    content: (
        hellas_store::content::LocalStore,
        hellas_store::content::Scope,
    ),
    admission: WorkAdmission,
    progress: PaidProgress,
) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
    let input = Admitted::checked(input, policy, facts, content, admission)?;
    execute(backend, input, progress).await
}

/// Run admitted `input` on `backend`. However the backend reports its
/// events, `progress` sees only the signed output prefix: a terminal or
/// failure reaches the caller once, in the returned transcript.
async fn execute<B: WorkBackend>(
    backend: &B,
    input: Admitted<PreparedInvocation>,
    progress: PaidProgress,
) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
    use hellas_rpc::protocol::invocation::output::{FAILURE, TERMINAL};
    let prefix: PaidProgress = Arc::new(move |event| {
        if matches!(event.event().body().kind(), TERMINAL | FAILURE) {
            return Ok(());
        }
        progress(event)
    });
    backend.execute_stream(input, prefix).await
}

/// What [`PaidEndpoint::begin_run`] found, and what may be done next.
#[derive(Debug)]
pub enum RunAdmission {
    /// The marker is durable and the backend has not been called.
    /// Invoke exactly once, with this retained input.
    Invoke(Box<Admitted<PreparedInvocation>>),
    /// This process marked the job and has not recorded its result.
    Running,
    /// A signed result already exists.
    Ready {
        /// The result.
        result: Box<WorkResult>,
        /// The provider's signature over its digest.
        signature: Sig,
    },
    /// A prior process left a running marker, or an accepted Fetch lost its
    /// in-memory input. Neither case is automatically re-executed.
    Indeterminate,
}

/// What one run of an accepted job produced.
///
/// [`Self::Completed`] is returned by at most one call per `work_id`,
/// ever: it is the answer of the call that invoked the backend. It is
/// *at most* rather than exactly one because that call can still fault —
/// a backend that refuses, or a store that will not take the result,
/// leaves a job whose `Completed` never comes.
///
/// Neither variant carries the transcript, and no caller needs one to:
/// the invocation's events are held by its content view and the result stream
/// serves them. Handing them back
/// here as well would put the answer in two places and make the second
/// one look authoritative.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunOutcome {
    /// This call invoked the backend and recorded its terminal.
    Completed {
        /// The result, now durable.
        result: WorkResult,
        /// The provider's signature over its digest.
        signature: Sig,
    },
    /// A signed result was already durable.
    Ready {
        /// The result.
        result: WorkResult,
        /// The provider's signature over its digest.
        signature: Sig,
    },
    /// The job is running in this process. Ask again.
    Running,
    /// A crash left the invocation unresolved.
    Indeterminate,
}

/// Why one run of an accepted job did not produce a result.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// The phase-boundary finalized-history catch-up did not complete.
    #[error("dispatch catch-up failed: {0}")]
    CatchUp(String),
    /// No open job on this channel carries this `work_id`.
    #[error("no open job on this channel carries this work id")]
    NoSuchJob,
    /// The job has no provider co-signature, so nothing authorises
    /// running it.
    #[error("a {phase} job has not been accepted, and may not run")]
    NotAccepted {
        /// How far the job has got.
        phase: JobPhase,
    },
    /// The readiness offered is not this endpoint's own channel.
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
    /// The readiness offered carries another execution policy than the
    /// one this endpoint accepts work under.
    #[error("the readiness offered was decided under another execution policy")]
    Policy,
    /// The deadlines can no longer be met, or the endpoint is behind.
    #[error(transparent)]
    Setup(#[from] WorkSetupError),
    /// The stored bundle is not a readable prepared input.
    #[error(transparent)]
    Record(#[from] PaidWorkError),
    /// The events offered are not this job's terminal transcript.
    #[error(transparent)]
    Transcript(PaidWorkError),
    /// The backend produced no transcript.
    #[error(transparent)]
    Backend(BackendFault),
    /// The store refused the step, or could not take it.
    #[error(transparent)]
    Store(#[from] WorkStoreError),
}

/// Reserve execution after input validation, then start it after durable acceptance.
/// Both callbacks run under the same endpoint lock, owned by the acceptance task.
pub type AcceptExecution = Box<
    dyn FnOnce(
            &PreparedInvocation,
            hellas_auth::PublicKey,
            ReadyChannel,
        ) -> Result<Box<dyn FnOnce(Digest) + Send>, BackendFault>
        + Send,
>;

/// Runs one accepted job on a real backend, at most once, ever.
///
/// The order, and the whole of why it is this order: the running marker
/// is committed while the endpoint lock is held, the lock is then
/// released, and only then is the backend called. Releasing the lock is
/// deliberate — the store must not be held across an
/// invocation that takes minutes — and it is safe because the marker on
/// the disk, not the lock, is what excludes a second call. A concurrent
/// call finds the job running; a call after a restart finds it
/// indeterminate.
///
/// A backend fault, or a transcript that is not this job's, ends the job
/// as failed. That releases the compute the co-signature reserved and
/// charges this client nothing, because neither is the client's doing.
///
/// # Errors
///
/// [`RunError::Backend`] for a backend fault and [`RunError::Transcript`]
/// for events that are not this job's terminal transcript — in both
/// cases after the job has been ended. If *that* ending cannot be
/// committed, the store's error is returned in place of the fault:
/// a job left running by a store that will not take its ending is the
/// more urgent fact, and it is the one an operator must see. Whatever
/// [`PaidEndpoint::begin_run`] and [`PaidEndpoint::record_result`]
/// raise otherwise.
pub async fn run_accepted_work<B>(
    service: &WorkService,
    ready: &ReadyChannel,
    backend: &B,
    work_id: Digest,
    permit: Option<WorkPermit>,
) -> Result<RunOutcome, RunError>
where
    B: WorkBackend + Sync,
{
    let admission = service.begin_run(work_id, ready).await?;
    let input = match admission {
        RunAdmission::Invoke(input) => *input,
        RunAdmission::Running => return Ok(RunOutcome::Running),
        RunAdmission::Indeterminate => return Ok(RunOutcome::Indeterminate),
        RunAdmission::Ready { result, signature } => {
            return Ok(RunOutcome::Ready {
                result: *result,
                signature,
            });
        }
    };
    let input = if let Some(permit) = permit {
        input.with_admission(WorkAdmission::reserved(permit))
    } else {
        input
    };
    let facts = input.facts().ok_or(PaidWorkError::Mismatch {
        field: "accepted invocation facts",
    })?;
    let progress_service = service.clone();
    let progress: PaidProgress =
        Arc::new(move |event| progress_service.publish_progress(work_id, &facts, event));

    let transcript = match execute(backend, input, progress).await {
        Ok(transcript) => transcript,
        Err(fault) => return Err(end_failed(service, work_id, RunError::Backend(fault)).await),
    };

    match service.record_result(work_id, &transcript).await {
        Ok((result, signature)) => Ok(RunOutcome::Completed { result, signature }),
        // A transcript that is not this job's, and a result the signed
        // envelope would not carry, are the same kind of fault: the
        // backend produced something this provider cannot turn into a
        // delivery. Both end the job, and both charge the client
        // nothing.
        Err(fault @ (RunError::Transcript(_) | RunError::Record(_))) => {
            Err(end_failed(service, work_id, fault).await)
        }
        Err(error) => Err(error),
    }
}

// ── Delivering the answer ─────────────────────────────────────────────

/// One whole delivery: the signed result and the transcript it
/// summarises.
///
/// The two travel together because neither is the answer alone. The
/// result is a pair of digests the provider stands behind; the
/// transcript is the signed events those digests authenticate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// The provider's signed result.
    pub result: WorkResult,
    /// The provider's signature over its digest.
    pub signature: Sig,
    /// The encoded transcript, as [`decode_transcript`](crate::model::work::decode_transcript) reads it.
    pub transcript: bytes::Bytes,
}

/// Why one delivery did not happen.
#[derive(Debug, thiserror::Error)]
pub enum DeliverError {
    /// No open job on this channel carries this `work_id`.
    #[error("no open job on this channel carries this work id")]
    NoSuchJob,
    /// The retained terminal records a permanent end to this job.
    #[error("the job ended permanently as {outcome}")]
    Terminated {
        /// The terminal's stable diagnostic name, without backend details.
        outcome: &'static str,
    },
    /// The job has no signed result, so there is nothing to deliver.
    #[error("a {phase} job has no result to deliver")]
    NoResult {
        /// How far the job has got.
        phase: JobPhase,
    },
    /// The readiness offered is not this endpoint's own channel.
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
    /// The readiness offered carries another execution policy than the
    /// one this endpoint works under.
    #[error("the readiness offered was decided under another execution policy")]
    Policy,
    /// The delivery margin no longer fits, or the endpoint is behind.
    #[error(transparent)]
    Setup(#[from] WorkSetupError),
    /// The request is not this channel's client's, on this connection.
    #[error("the delivery request is not this channel's client's over this connection")]
    Unbound,
    /// The transport exposes no connection exporter, so nothing here
    /// can be bound to it.
    #[error("this transport exposes no connection exporter to bind a delivery request to")]
    Unbindable,
    /// The response is larger than the frame both parties authorized.
    #[error("the delivered frame is {actual} bytes, over the authorized {limit}")]
    OverFrame {
        /// Bytes the encoded delivery occupies.
        actual: u64,
        /// Bytes the signed execution policy allows.
        limit: u64,
    },
    /// A private-record rule refused the delivered bytes.
    #[error(transparent)]
    Record(#[from] PaidWorkError),
    /// The store refused the step, or could not take it.
    #[error(transparent)]
    Store(#[from] WorkStoreError),
    /// The provider refused to deliver.
    #[error("the provider refused as {refusal}: {reason}")]
    Refused {
        /// Which of the six answers came back.
        refusal: WorkRefusal,
        /// The provider's diagnostic text, unchecked and uncovered by
        /// any digest.
        reason: String,
    },
    /// The response was not one of the shapes the service defines.
    #[error("the provider's response has no readable {0}")]
    Malformed(&'static str),
    /// The call did not complete.
    #[error("the work call failed: {0}")]
    Transport(#[from] WireStatus),
}

impl From<DeliverError> for Refusal {
    /// What a provider says on the wire when it will not deliver.
    ///
    /// The distinction the client's orchestration turns on is
    /// retryable-or-not. A job that has been accepted and has not
    /// finished is `NotReady` — asking again is exactly the right thing
    /// and is how a client learns the answer exists — while a job this
    /// channel does not have is `Declined`, because no wait produces
    /// one. A passed deadline is permanent, a cursor that has not caught
    /// up is the provider's own lag, and a store that will not take
    /// the release is the provider's storage.
    ///
    /// The client-only arms are mapped so the match is total; a provider
    /// never builds one, and no test claims it does.
    fn from(error: DeliverError) -> Self {
        let reason = error.to_string();
        let code = match error {
            DeliverError::NoSuchJob | DeliverError::Terminated { .. } => WorkRefusal::Declined,
            DeliverError::NoResult { .. } => WorkRefusal::NotReady,
            DeliverError::Endpoint(EndpointError::CatchingUp | EndpointError::ObservationStale) => {
                WorkRefusal::NotReady
            }
            DeliverError::Endpoint(
                EndpointError::NotAdmitting | EndpointError::Poisoned | EndpointError::Unsettled,
            ) => WorkRefusal::Unavailable,
            DeliverError::Unbound => WorkRefusal::Invalid,
            DeliverError::Setup(setup) => return Refusal::from(setup),
            DeliverError::Store(store) => return Refusal::from(store),
            _ => WorkRefusal::Invalid,
        };
        Self::new(code, reason)
    }
}

// ── Paying for the answer ─────────────────────────────────────────────

/// Why one payment did not happen.
///
/// Shared by both halves of the exchange, like [`DeliverError`], because
/// the two endpoints run the same rules over the same records; the arms
/// only one of them can raise are documented where they are mapped.
#[derive(Debug, thiserror::Error)]
pub enum PaymentError {
    /// The certificate is durable but a live close can still settle below it.
    #[error("signed payment {cumulative} awaits finalized coverage")]
    AwaitingConfirmation { cumulative: u64 },
    /// The contest no longer admits a raise to this signed amount.
    #[error("signed payment {cumulative} requires cooperative settlement")]
    CooperativeOnly { cumulative: u64 },
    #[error(
        "finalized close paid {paid} with a shortfall of {shortfall} on signed cumulative {cumulative}"
    )]
    SettledShort {
        cumulative: u64,
        paid: u64,
        shortfall: u64,
    },
    /// The channel closed, but no source retains its Close to say whether
    /// the closing lane covered this payment.
    #[error(
        "the channel closed without a recoverable Close; signed payment {cumulative} is unverified"
    )]
    SettlementUnverifiable { cumulative: u64 },
    /// The shared client endpoint is unavailable.
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
    /// No open job on this channel carries this `work_id`.
    #[error("no open job on this channel carries this work id")]
    NoSuchJob,
    /// The job has no signed result, so there is nothing to pay for.
    #[error("a {phase} job has no result to pay for")]
    NotPayable {
        /// How far the job has got.
        phase: JobPhase,
    },
    /// A private-record rule refused the bytes.
    #[error(transparent)]
    Record(#[from] PaidWorkError),
    /// The store refused the step, or could not take it.
    #[error(transparent)]
    Store(#[from] WorkStoreError),
    /// The peer refused.
    #[error("the provider refused as {refusal}: {reason}")]
    Refused {
        /// Which of the six answers came back.
        refusal: WorkRefusal,
        /// The provider's diagnostic text, unchecked and uncovered by
        /// any digest.
        reason: String,
    },
    /// The message was not one of the shapes the service defines.
    #[error("the message has no readable {0}")]
    Malformed(&'static str),
    /// The provider acknowledged crediting an amount other than the one
    /// this client signed for.
    #[error("the provider acknowledged crediting {credited}, not the {signed} it was sent")]
    Acknowledged {
        /// Cumulative the client's certificate names.
        signed: u64,
        /// Cumulative the provider says it credited.
        credited: u64,
    },
    /// The call did not complete.
    #[error("the work call failed: {0}")]
    Transport(#[from] WireStatus),
}

impl From<PaymentError> for Refusal {
    /// What a provider says on the wire when it will not credit.
    ///
    /// A job this channel does not have is `Declined`: no wait produces
    /// one. A job with no result yet is `NotReady`, because that is the
    /// one answer asking again can change. Everything else about this
    /// call is a rule over bytes the caller sent, and the store's own
    /// mapping is what grades those.
    ///
    /// Three arms are a client's own and no provider builds them: a
    /// refusal it read, a response it could not read, and an
    /// acknowledgement that did not match. They are mapped so the match
    /// is total, and no test claims a provider reaches them.
    fn from(error: PaymentError) -> Self {
        let reason = error.to_string();
        let code = match error {
            PaymentError::NoSuchJob | PaymentError::SettlementUnverifiable { .. } => {
                WorkRefusal::Declined
            }
            PaymentError::NotPayable { .. } => WorkRefusal::NotReady,
            PaymentError::Endpoint(error) => endpoint_refusal(error),
            PaymentError::Store(store) => return Refusal::from(store),
            _ => WorkRefusal::Invalid,
        };
        Self::new(code, reason)
    }
}

/// Reads one kernel certificate from exactly its canonical bytes.
fn earned_certificate(bytes: &[u8]) -> Option<LaneCert> {
    let (certificate, consumed) = LaneCert::decode(bytes).ok()?;
    (consumed == bytes.len()).then_some(certificate)
}

/// Returns the request that carries one retained payment.
fn admit_request(channel_id: Digest, payment: &PaidCertificate) -> AdmitCertificateRequest {
    AdmitCertificateRequest {
        route: Some(hellas_rpc::pb::work::WorkRoute::payment(channel_id)),
        certificate: encode_kernel(&payment.certificate),
        binding: payment.binding.encode(),
        binding_signature: payment.binding_signature.as_bytes().to_vec(),
        certificate_signature: payment.certificate_signature.as_bytes().to_vec(),
    }
}

/// Ends the job as failed, and returns `fault` if that ending was
/// recorded.
async fn end_failed(service: &WorkService, work_id: Digest, fault: RunError) -> RunError {
    match service.end_run(work_id).await {
        Ok(()) => fault,
        Err(error) => error,
    }
}

/// The generated `Work` handler over one provider endpoint.
///
/// Cheap to clone and shared by every connection a node serves, because
/// one channel has one store however many peers dial it.
///
/// The lock is the endpoint's, not the store's: the store already
/// refuses a second *process*, and this is what serialises the
/// concurrent calls of one. Acquiring it yields to other tasks. Store I/O
/// may await under the guard; chain, transport and backend waits must release it.
///
/// One type carries both halves because one handler answers the wire,
/// and the halves are not both always present: [`Self::close_only`]
/// serves a channel that admits no new work, and every admission method
/// on it answers [`EndpointError::NotAdmitting`] until
/// [`ChannelObserver::observe_ready`] is given a fresh readiness decision. Nothing
/// about a close consults that option.
#[derive(Clone)]
pub struct WorkService {
    observer: ChannelObserver,
    progress: Arc<Mutex<std::collections::BTreeMap<Digest, stream::Progress>>>,
}

impl Deref for WorkService {
    type Target = ChannelObserver;

    fn deref(&self) -> &ChannelObserver {
        &self.observer
    }
}

/// Shares finalized-history and readiness updates with the request owner.
/// Cloning this handle cannot create another payer. Driving remains exclusive.
#[derive(Clone)]
pub struct ChannelObserver {
    pub(super) endpoint: Arc<EndpointLock<PaidEndpoint>>,
    pub(super) driving: Arc<AtomicBool>,
    defense: Arc<tokio::sync::Notify>,
    /// Ages reads and bounds this channel's waits.
    pub(super) context: Arc<commonware_runtime::tokio::Context>,
}

impl EndpointLock<PaidEndpoint> {
    /// Takes the lock. The last holder may have been cancelled during a write,
    /// so nobody sees the channel before it is as the database has it.
    pub(super) async fn settled(&self) -> Result<EndpointGuard<'_, PaidEndpoint>, EndpointError> {
        let mut held = self.lock().await.map_err(|()| EndpointError::Poisoned)?;
        held.settle().await?;
        Ok(held)
    }

    /// [`Self::settled`] for a task that outlives its caller.
    pub(super) async fn settled_owned(
        &self,
    ) -> Result<OwnedEndpointGuard<PaidEndpoint>, EndpointError> {
        let mut held = self
            .lock_owned()
            .await
            .map_err(|()| EndpointError::Poisoned)?;
        held.settle().await?;
        Ok(held)
    }
}

impl ChannelObserver {
    /// Wakes the exclusive watcher when new signed evidence needs to reach the chain.
    pub async fn defense_requested(&self) {
        self.defense.notified().await;
    }

    async fn endpoint(&self) -> Result<EndpointGuard<'_, PaidEndpoint>, EndpointError> {
        self.endpoint.settled().await
    }

    /// Reads local state without holding it across an await.
    pub async fn with_state<R>(
        &self,
        read: impl FnOnce(&Channel) -> R,
    ) -> Result<R, EndpointError> {
        Ok(read(self.endpoint().await?.state()))
    }

    /// How much longer the last confirmed read keeps admitting; zero once
    /// it no longer does. Never contacts a validator.
    pub async fn freshness(&self) -> Result<std::time::Duration, EndpointError> {
        let endpoint = self.endpoint().await?;
        Ok(endpoint.observation.remaining(self.context.current()))
    }

    /// Readiness from a confirmation that has not lapsed. A lapsed one waits
    /// for the observer's next change; every other refusal is final.
    ///
    /// # Errors
    ///
    /// The refusals of [`Self::readiness`] other than
    /// [`EndpointError::ObservationStale`].
    pub async fn fresh_readiness(&self) -> Result<ReadyChannel, EndpointError> {
        loop {
            let changed = self.endpoint.changed().notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            match self.readiness().await {
                Err(EndpointError::ObservationStale) => {
                    // The sender lives as long as `self`.
                    changed.await;
                }
                ready => return ready,
            }
        }
    }
}

/// The authority to advance this channel's cursor, and the only thing
/// that has it.
///
/// Positive rather than absent: driving is not "whatever a caller can
/// still reach", it is this handle, and there is one of it. The
/// ownership is the *channel's*, not a job's, because the cursor is the
/// channel's — a driver naming some other digest is not a second
/// channel, it is a second driver of this one, and
/// [`WorkService::drive`] refuses it whatever it names.
///
/// Known bound: the slot is returned by [`Drop`], which covers success,
/// error, unwind and a dropped future, but a safe
/// `std::mem::forget(driver)` leaks the handle and leaves the slot taken
/// for the life of the process. Every later [`WorkService::drive`] then
/// answers [`EndpointError::CatchingUp`]. That is a local denial of
/// service a caller can only do to itself, and it fails closed — no
/// cursor moves, and no second driver of this channel appears.
pub struct ChannelDriver<'a> {
    service: &'a ChannelObserver,
}

impl Drop for ChannelDriver<'_> {
    fn drop(&mut self) {
        self.service.driving.store(false, Ordering::Release);
    }
}

impl ChannelDriver<'_> {
    async fn note_height(&self, observed: &ObservedChannel<'_>) -> Result<(), CatchUpError> {
        let mut endpoint = self
            .service
            .endpoint()
            .await
            .map_err(|_| CatchUpError::Busy)?;
        endpoint.note_advance(observed, self.service.context.current());
        Ok(())
    }

    /// Applies one certified read under the same lock used by payments.
    pub async fn observe(&mut self, observed: &ObservedChannel<'_>) -> Result<u64, CatchUpError> {
        let _changed = self.service.endpoint.announce();
        self.note_height(observed).await?;
        let service = self.service;
        let mut store = self.store().await?;
        let now = service.context.current();
        observe(&mut store, observed, &Secp256k1Verifier::new(), now).await?;
        Ok(store.state().cursor().0)
    }

    /// Applies one certified read, resubmits this channel's retained
    /// close start if it has not landed, and answers a contest opened
    /// below what this endpoint holds.
    ///
    /// The same one step [`PaidEndpoint::advance_close`] is, in the
    /// borrow shape a served channel has: the store is taken for the
    /// read and for the record that fixes the answer, and it is not held
    /// across the sink's wait. So a close drives while this channel's
    /// requests keep being answered.
    ///
    /// # Errors
    ///
    /// [`CatchUpError::Busy`] when the endpoint is unreachable, and
    /// whatever [`crate::work_close::advance_close`] raises otherwise.
    pub async fn advance_close<T>(
        &mut self,
        observed: &ObservedChannel<'_>,
        sink: &T,
    ) -> Result<CloseProgress, CatchUpError>
    where
        T: TxSink + ?Sized,
    {
        let _changed = self.service.endpoint.announce();
        self.note_height(observed).await?;
        let now = self.service.context.current();
        advance_close(observed, sink, self, &Secp256k1Verifier::new(), now).await
    }

    /// Submit a unilateral Start once no further job fits and payer obligations have drained.
    /// The certified read must already have been applied by this driver.
    ///
    /// # Errors
    ///
    /// Returns [`CatchUpError`] if the store cannot prepare the Start or the sink fails.
    pub async fn close_after_last_job<T: TxSink + ?Sized>(
        &mut self,
        sink: &T,
    ) -> Result<(), CatchUpError> {
        let start = {
            let mut endpoint = self
                .service
                .endpoint()
                .await
                .map_err(|_| CatchUpError::Busy)?;
            let state = endpoint.state();
            if state.cursor().0 >= state.channel().payment_terms().horizon.get()
                || state.has_job_window()
                || state.signatures_frozen()
                || state.check_drained().is_err()
            {
                return Ok(());
            }
            endpoint.prepare_close().await?
        };
        sink.submit(Tx::move_action(start)).await?;
        Ok(())
    }
}

/// A store projection that retains endpoint ownership and panic handling.
struct ChannelStoreGuard<'a>(EndpointGuard<'a, PaidEndpoint>);

impl Deref for ChannelStoreGuard<'_> {
    type Target = ChannelStore;
    fn deref(&self) -> &ChannelStore {
        &self.0.store
    }
}

impl DerefMut for ChannelStoreGuard<'_> {
    fn deref_mut(&mut self) -> &mut ChannelStore {
        &mut self.0.store
    }
}

impl CloseChannel for ChannelDriver<'_> {
    async fn store(&mut self) -> Result<impl DerefMut<Target = ChannelStore> + Send, CatchUpError> {
        Ok(ChannelStoreGuard(
            self.service
                .endpoint()
                .await
                .map_err(|_| CatchUpError::Busy)?,
        ))
    }

    async fn fix_answer(&mut self, start_id: StartId) -> Result<Option<Tx>, CatchUpError> {
        let mut endpoint = self
            .service
            .endpoint()
            .await
            .map_err(|_| CatchUpError::Busy)?;
        endpoint.fix_answer(start_id).await
    }
}

impl ChannelObserver {
    /// Requires a live background observer before accepting or releasing work.
    pub async fn require_observer(&self) -> Result<(), EndpointError> {
        let _changed = self.endpoint.announce();
        let mut endpoint = self.endpoint().await?;
        endpoint.require_observer();
        Ok(())
    }

    /// Publishes readiness decided from the read the store's cursor
    /// holds. A repeated height keeps its original local age.
    ///
    /// # Errors
    ///
    /// [`EndpointError::CatchingUp`] when the decision is newer than the
    /// cursor, [`EndpointError::ObservationStale`] when the cursor's read
    /// is older than the channel's freshness bound, and the binding errors.
    pub async fn observe_ready(&self, ready: ReadyChannel) -> Result<(), EndpointError> {
        let _changed = self.endpoint.announce();
        let mut endpoint = self.endpoint().await?;
        if ready.finalized_height() != endpoint.state().cursor().0 {
            return Err(EndpointError::CatchingUp);
        }
        let height = ready.finalized_height();
        bind(&ready, &endpoint.store, &endpoint.signer)?;
        let confirmed =
            endpoint
                .observation
                .confirm(height, ready.certified_at_ms(), self.context.current());
        if matches!(confirmed, Ok(()) | Err(EndpointError::ObservationStale)) {
            endpoint.ready = Some(ready);
        }
        confirmed
    }

    /// Withdraws release permission after a coherent finalized readiness denial.
    /// The last policy remains available for recording completed upstream work.
    pub async fn observe_unavailable(&self, height: u64) -> Result<(), EndpointError> {
        let _changed = self.endpoint.announce();
        let mut endpoint = self.endpoint().await?;
        if height < endpoint.state().cursor().0 {
            return Ok(());
        }
        endpoint.observation.reject(height);
        Ok(())
    }

    /// Reads current local admission; no chain I/O is performed.
    pub async fn readiness(&self) -> Result<ReadyChannel, EndpointError> {
        let endpoint = self.endpoint().await?;
        if !endpoint.accepting || endpoint.state().is_closing() {
            return Err(EndpointError::NotAdmitting);
        }
        endpoint.admitting(self.context.current()).cloned()
    }

    /// Revokes observer freshness without discarding results or close duties.
    pub async fn suspend(&self) -> Result<(), EndpointError> {
        let _changed = self.endpoint.announce();
        let mut endpoint = self.endpoint().await?;
        let cursor = endpoint.state().cursor().0;
        endpoint.observation.suspend(cursor);
        Ok(())
    }

    /// Takes this channel's one cursor-driving authority, or says it is
    /// already taken.
    ///
    /// Channel-wide and service-owned: the slot is this service's own
    /// flag, so no caller-supplied name buys a second one. Ordinary brief
    /// store operations do not contend on it, so a completed backend
    /// transcript waits for the endpoint lock and is never dropped merely
    /// because a watcher poll is running.
    ///
    /// # Errors
    ///
    /// [`EndpointError::CatchingUp`] while a driver is live.
    pub fn drive(&self) -> Result<ChannelDriver<'_>, EndpointError> {
        self.driving
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| EndpointError::CatchingUp)?;
        Ok(ChannelDriver { service: self })
    }

    /// Disables admission and payment replay while the watcher locates the
    /// finalized Close, and returns the blocks it lies between.
    pub async fn observe_absence(
        &self,
        edge: hellas_kernel::EdgeId,
        read: &ObservedChannel<'_>,
    ) -> Result<crate::work_store::EdgeConsumed, CatchUpError> {
        let _changed = self.endpoint.announce();
        let mut driver = self.drive().map_err(|_| CatchUpError::Busy)?;
        let mut store = driver.store().await?;
        let consumed =
            crate::work_close::observe_absence(&mut store, edge, read, &Secp256k1Verifier::new())
                .await?;
        drop(store);
        self.observe_unavailable(read.height)
            .await
            .map_err(|_| CatchUpError::Busy)?;
        Ok(consumed)
    }

    /// Applies one certified read and services whatever close duty it
    /// shows, under one driver.
    ///
    /// The whole of what a caller with a clock does to a live edge, and
    /// the reason this channel's requests are still answered while it
    /// runs: the endpoint is borrowed per apply and per record, never
    /// across the sink's wait.
    ///
    /// # Errors
    ///
    /// [`CatchUpError::Busy`] while another driver owns this channel,
    /// and whatever [`ChannelDriver::advance_close`] raises otherwise.
    pub async fn advance_close<T>(
        &self,
        observed: &ObservedChannel<'_>,
        sink: &T,
    ) -> Result<CloseProgress, CatchUpError>
    where
        T: TxSink + ?Sized,
    {
        let mut driver = self.drive().map_err(|_| CatchUpError::Busy)?;
        driver.advance_close(observed, sink).await
    }
}

impl WorkService {
    /// Wraps one provider endpoint as a dispatchable service.
    #[must_use]
    pub fn new(context: commonware_runtime::tokio::Context, endpoint: PaidEndpoint) -> Self {
        Self {
            observer: ChannelObserver {
                endpoint: Arc::new(EndpointLock::new(endpoint)),
                driving: Arc::new(AtomicBool::new(false)),
                defense: Arc::new(tokio::sync::Notify::new()),
                context: Arc::new(context),
            },
            progress: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
        }
    }

    /// Payment, incoming work and the watcher borrow this same endpoint and driver slot.
    pub fn payer(&self) -> ClientService {
        ClientService {
            worker: self.clone(),
        }
    }

    /// Wraps one close half as a service that drives closes and admits
    /// no new work.
    ///
    /// This is the mount a channel gets when
    /// [`WorkChannelDescriptor::check_ready`](crate::model::setup::WorkChannelDescriptor::check_ready)
    /// has nothing to say: a contest is open, the channel is settled, or
    /// the admission horizon has passed. Every one of those is a state a
    /// close driver exists for, and none of them is a readiness
    /// decision, so there is none to pass.
    #[must_use]
    pub fn close_only(
        context: commonware_runtime::tokio::Context,
        endpoint: CloseEndpoint,
    ) -> Self {
        Self::new(context, PaidEndpoint::close_only(endpoint))
    }

    /// Finish provider unaccepted content cleanup and release the channel
    /// after request execution and observation have drained.
    pub async fn close(&self) -> Result<(), WorkStoreError> {
        let _changed = self.endpoint.announce();
        self.endpoint.lock_for_shutdown().await.close().await
    }

    /// Stop new acceptances while admitted execution and delivery retain their policy.
    pub async fn quiesce(&self) -> Result<(), EndpointError> {
        let _changed = self.endpoint.announce();
        self.endpoint().await?.accepting = false;
        Ok(())
    }

    /// Ends admission and delivery while retaining the channel and close duties.
    pub async fn stop(&self) -> Result<(), EndpointError> {
        let _changed = self.endpoint.announce();
        self.endpoint().await?.stop_work();
        Ok(())
    }

    /// Accepted jobs, excluding retained work whose input could not be restored.
    pub async fn accepted_work_ids(&self) -> Result<Vec<Digest>, EndpointError> {
        let endpoint = self.endpoint().await?;
        Ok(endpoint
            .state()
            .jobs()
            .filter(|job| {
                job.authorization().worker == endpoint.state().side()
                    && job.phase() == JobPhase::Accepted
                    && (!job.authorization().retention.should_retain()
                        || endpoint.store.contents.contains_key(&job.work_id()))
            })
            .map(|job| job.work_id())
            .collect())
    }

    /// Signs, or returns, this channel's retained close start.
    ///
    /// # Errors
    ///
    /// [`CloseError::Endpoint`] when the endpoint is unreachable, and
    /// whatever [`PaidEndpoint::prepare_close`] raises otherwise.
    pub async fn prepare_close(&self) -> Result<Move, CloseError> {
        let _changed = self.endpoint.announce();
        self.endpoint().await?.prepare_close().await
    }

    /// Builds the close that ends this endpoint's contest, from one
    /// coherent finalized read.
    ///
    /// # Errors
    ///
    /// [`CloseError::Endpoint`] when the endpoint is unreachable, and
    /// whatever [`PaidEndpoint::contested_close`] raises otherwise.
    pub async fn contested_close(&self, observed: &ObservedChannel<'_>) -> Result<Tx, CloseError> {
        self.endpoint().await?.contested_close(observed)
    }

    // There is deliberately no `respond_to_close` here.
    //
    // An answer to a contest is not bytes, it is a sequence: read to the
    // block that opened it, fix the answer on the disk, offer it to a
    // sink, and let what the sink did decide whether the cursor may move
    // past the duty. A service method returning the transaction would be
    // handing out a submittable duty that no hand-off state accounts
    // for, and two callers could take the same one.
    // [`ChannelDriver::advance_close`] owns source, sink and hand-off
    // together, is the only operation that couples the three, and there
    // is one driver of this channel at a time. A caller holding the
    // endpoint itself can still build a response with
    // [`PaidEndpoint::respond_to_close`] — that is not the claim
    // here; the claim is that *this service* hands out no submittable
    // answer, only a driver that offers one and then records what
    // became of it.

    /// Whether the endpoint reached the certified anchor before its deadline.
    async fn wait_for_anchor(&self, anchor: WorkAnchor) -> Result<bool, EndpointError> {
        let deadline = self.context.current() + OBSERVATION_MAX_AGE;
        loop {
            let changed = self.endpoint.changed().notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let endpoint = self.endpoint().await?;
            if !endpoint.accepting || endpoint.state().is_closing() {
                return Err(EndpointError::NotAdmitting);
            }
            if endpoint.state().cursor().0 >= anchor.height.get() {
                return Ok(true);
            }
            drop(endpoint);
            tokio::select! {
                biased;
                () = self.context.sleep_until(deadline) => return Ok(false),
                () = &mut changed => {}
            }
        }
    }

    /// Keep the authenticated proposal pending while certified progress is
    /// unavailable. Retained signatures and permanent refusals do not wait.
    pub async fn accept(
        &self,
        request: &AcceptWorkRequest,
        execution: Option<AcceptExecution>,
    ) -> Result<AcceptWorkResponse, WireStatus> {
        self.accept_with_anchor(request, execution, |_| {
            core::future::ready(AnchorCertification::NotCertified)
        })
        .await
    }

    /// Admits a proposal, authenticating older finalized anchors with the caller's chain source.
    pub async fn accept_with_anchor<F, Fut>(
        &self,
        request: &AcceptWorkRequest,
        execution: Option<AcceptExecution>,
        verify_anchor: F,
    ) -> Result<AcceptWorkResponse, WireStatus>
    where
        F: Fn(WorkAnchor) -> Fut + Send + Sync,
        Fut: Future<Output = AnchorCertification> + Send,
    {
        let proposal = match self.endpoint().await {
            Ok(endpoint) => endpoint.authenticate_proposal(request).map(|proposal| {
                let upload_generation = endpoint.store.upload_generation(proposal.2);
                (proposal, upload_generation)
            }),
            Err(error) => Err(Refusal::new(endpoint_refusal(error), error.to_string())),
        };
        let (proposal, upload_generation) = match proposal {
            Ok(proposal) => proposal,
            Err(refusal) => return Ok(acceptance_response(Err(refusal))),
        };
        let mut verified = false;
        let (endpoint, ready) = loop {
            let changed = self.endpoint.changed().notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let endpoint = self.endpoint.settled_owned().await;
            let ready = endpoint
                .as_ref()
                .map_err(|error| *error)
                .and_then(|endpoint| endpoint.admitting(self.context.current()).cloned());
            let waiting = matches!(ready, Err(EndpointError::ObservationStale))
                && endpoint.as_ref().is_ok_and(|endpoint| {
                    endpoint.accepting
                        && !endpoint.state().is_closing()
                        && matches!(endpoint.prior_acceptance(&proposal.0, proposal.2), Ok(None))
                });
            if waiting {
                drop(endpoint);
                changed.await;
                continue;
            }
            if let (Ok(held), Ok(ready)) = (&endpoint, &ready)
                && !verified
                && matches!(held.prior_acceptance(&proposal.0, proposal.2), Ok(None))
            {
                let (height, payload) = held.state().cursor();
                let anchor = proposal.0.anchor;
                let current =
                    anchor.height.get() == height && anchor.payload.as_bytes() == &payload;
                if !current && ready.check_caught_up(height).is_ok() {
                    drop(endpoint);
                    match verify_anchor(anchor).await {
                        AnchorCertification::Certified => {}
                        AnchorCertification::TimedOut => return Err(anchor_timeout()),
                        AnchorCertification::NotCertified => {
                            // Recheck under the writer so a concurrent acceptance wins
                            // and any completed upload for this opening is freed.
                            break (
                                self.endpoint.settled_owned().await,
                                Err(Refusal::invalid("proposal anchor is not a certified block")),
                            );
                        }
                        AnchorCertification::Unavailable => {
                            // Another call may have committed while the lookup ran.
                            break (
                                self.endpoint.settled_owned().await,
                                Err(Refusal::new(
                                    WorkRefusal::NotReady,
                                    "no certified source could check the proposal anchor",
                                )),
                            );
                        }
                    }
                    if anchor.height.get() > height {
                        match self.wait_for_anchor(anchor).await {
                            Ok(true) => {}
                            Ok(false) => return Err(anchor_timeout()),
                            Err(error) => {
                                break (
                                    self.endpoint.settled_owned().await,
                                    Err(Refusal::new(endpoint_refusal(error), error.to_string())),
                                );
                            }
                        }
                    }
                    verified = true;
                    continue;
                }
            }
            break (
                endpoint,
                ready.map_err(|error| Refusal::new(endpoint_refusal(error), error.to_string())),
            );
        };
        let result = match endpoint {
            Ok(mut endpoint) => {
                let (request, changed) = (request.clone(), self.endpoint.announce());
                // Acceptance, publication and RAM transfer retain the writer even
                // when the RPC drops its response after a commit started.
                tokio::spawn(async move {
                    let _changed = changed;
                    // Use the readiness captured under this same writer; neither
                    // observer suspension nor task scheduling can split admission.
                    let work = proposal.2;
                    let result = endpoint.decide(&request, execution, ready, proposal).await;
                    if let Err(ref refused) = result
                        && let Some((_, _, Some(upload))) = endpoint.store.contents.get_mut(&work)
                        && upload_generation == Some(upload.generation)
                        && (!upload.active || refused.code == WorkRefusal::Declined)
                    {
                        upload.refused = true;
                    }
                    acceptance_response(result)
                })
                .await
                .map_err(|_| EndpointError::Poisoned)
            }
            Err(error) => Err(error),
        };
        Ok(match result {
            Ok(response) => response,
            Err(error) => AcceptWorkResponse::refused(WorkRefused {
                grant: None,
                code: endpoint_refusal(error).code() as i32,
                reason: error.to_string(),
            }),
        })
    }

    /// Admits one accepted job for a real invocation, and commits the
    /// running marker before it says so.
    ///
    /// # Errors
    ///
    /// [`RunError::Endpoint`] when the endpoint is unreachable, and
    /// whatever [`PaidEndpoint::begin_run`] raises otherwise.
    pub async fn begin_run(
        &self,
        work_id: Digest,
        ready: &ReadyChannel,
    ) -> Result<RunAdmission, RunError> {
        let _changed = self.endpoint.announce();
        let mut endpoint = self.endpoint().await?;
        let mut result = endpoint
            .begin_run(work_id, ready, self.context.current())
            .await;
        if let Ok(RunAdmission::Invoke(input)) = &mut result {
            let authorization = *endpoint
                .state()
                .job_by_id(work_id)
                .ok_or(RunError::NoSuchJob)?
                .authorization();
            input.bind_scope(self.content_scope(input.content().1.clone(), authorization));
        }
        result
    }

    /// Signs and commits the result of one invocation's transcript.
    ///
    /// # Errors
    ///
    /// [`RunError::Endpoint`] when the endpoint is unreachable, and
    /// whatever [`PaidEndpoint::record_result`] raises otherwise.
    pub async fn record_result(
        &self,
        work_id: Digest,
        transcript: &[OutputEventEnvelope],
    ) -> Result<(WorkResult, Sig), RunError> {
        let _changed = self.endpoint.announce();
        let completed = self
            .endpoint()
            .await?
            .record_result(work_id, transcript)
            .await?;
        self.progress
            .lock()
            .map_err(|_| RunError::Backend(BackendFault::caused_by(ProgressError::Poisoned)))?
            .remove(&work_id);
        Ok(completed)
    }

    /// Ends the open job as this provider's own failure.
    ///
    /// # Errors
    ///
    /// [`RunError::Endpoint`] when the endpoint is unreachable, and
    /// whatever [`PaidEndpoint::end_run`] raises otherwise.
    pub async fn end_run(&self, work_id: Digest) -> Result<(), RunError> {
        let _changed = self.endpoint.announce();
        let result = self.endpoint().await?.end_run(work_id).await;
        let cleanup = self
            .progress
            .lock()
            .map(|mut progress| {
                progress.remove(&work_id);
            })
            .map_err(|_| RunError::Backend(BackendFault::caused_by(ProgressError::Poisoned)));
        result.and(cleanup)
    }

    /// Ends a job once its released result is a signed failure.
    pub(super) async fn end_failed_delivery(&self, work_id: Digest) -> Result<(), RunError> {
        let _changed = self.endpoint.announce();
        self.endpoint()
            .await?
            .end_failed_delivery(work_id)
            .await
            .map_err(RunError::Store)
    }

    /// Releases one job's answer, or says why not.
    ///
    /// The exporter comes from `context`, which is the transport's own
    /// account of the connection this request arrived on. It is never
    /// read out of the request: a value the caller chooses proves
    /// nothing about where the caller is.
    ///
    /// The readiness it releases against is this service's own, which is
    /// the endpoint's — the one the channel was configured with, at the
    /// height it was decided at. Its freshness is the operator's in
    /// exactly the sense [`ReadyChannel`] documents; what is measured
    /// against it is the height this endpoint has actually processed
    /// finalized blocks through.
    async fn retained_delivery(
        &self,
        request: &StreamResultRequest,
        context: &TransportContext,
        frame: StreamFrame,
    ) -> Result<Delivery, Refusal> {
        let exporter = context
            .open_exporter
            .ok_or_else(|| Refusal::from(DeliverError::Unbindable))?;
        let mut endpoint = self
            .endpoint()
            .await
            .map_err(|e| Refusal::new(endpoint_refusal(e), e.to_string()))?;
        let now = self.context.current();
        let work_id = endpoint
            .reserve_ready_release(request, &exporter, frame, now)
            .await
            .map_err(Refusal::from)?;
        endpoint
            .store
            .load_retained_input(work_id)
            .await
            .map_err(|e| Refusal::from(DeliverError::from(e)))?;
        let facts = endpoint.job_facts(work_id, now).map_err(Refusal::from)?;
        endpoint
            .store
            .load_retained_transcript(work_id, facts.max_spool_bytes, false)
            .await
            .map_err(|e| Refusal::from(DeliverError::from(e)))?;
        // The endpoint remains locked from authorization through this snapshot.
        let job = endpoint
            .state()
            .job_by_id(work_id)
            .ok_or_else(|| Refusal::from(DeliverError::NoSuchJob))?;
        let (result, signature) = job
            .result()
            .ok_or_else(|| Refusal::from(DeliverError::NoResult { phase: job.phase() }))?;
        Ok(Delivery {
            result: *result,
            signature: *signature,
            transcript: job.transcript.clone(),
        })
    }

    /// Admits one payment, or says why not.
    ///
    /// The answer is produced after [`PaidEndpoint::admit`] returns,
    /// which is after its record is committed. Nothing on this path can
    /// acknowledge a payment the disk does not hold.
    async fn credit(&self, request: &AdmitCertificateRequest) -> AdmitCertificateResponse {
        // Announced when the call ends, so its own wait never wakes it.
        let _changed = self.endpoint.announce();
        // One bound across every notification. A commit that has
        // already started is outside it.
        let deadline = self.context.current() + OBSERVATION_MAX_AGE;
        let outcome = loop {
            let changed = self.endpoint.changed().notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let mut endpoint = match self.endpoint().await {
                Ok(endpoint) => endpoint,
                Err(error) => break Err(PaymentError::from(error)),
            };
            let payer = endpoint.state().side().other();
            let previous = endpoint.state().highest_signed_cumulative(payer);
            let now = self.context.current();
            let result = endpoint.admit(request, now).await;
            if matches!(result, Err(PaymentError::AwaitingConfirmation { .. }))
                && endpoint.state().highest_signed_cumulative(payer) > previous
            {
                self.defense.notify_one();
            }
            // A stale worker has durably saved the incoming certificate. Wait
            // briefly for an advancing read to establish unilateral coverage.
            if !matches!(result, Err(PaymentError::AwaitingConfirmation { .. }))
                || !matches!(
                    endpoint.observation.check(now),
                    Err(EndpointError::ObservationStale)
                )
                || !endpoint.accepting
                || endpoint.state().is_closing()
            {
                break result;
            }
            drop(endpoint);
            tokio::select! {
                biased;
                () = self.context.sleep_until(deadline) => break result,
                () = &mut changed => {}
            }
        };
        AdmitCertificateResponse {
            outcome: Some(match outcome {
                Err(PaymentError::AwaitingConfirmation { cumulative }) => {
                    AdmitOutcome::AwaitingConfirmation(cumulative)
                }
                Err(PaymentError::CooperativeOnly { cumulative }) => {
                    AdmitOutcome::CooperativeOnly(cumulative)
                }
                Err(PaymentError::SettledShort {
                    cumulative,
                    paid,
                    shortfall,
                }) => AdmitOutcome::SettledShort(hellas_rpc::pb::work::WorkSettledShort {
                    signed_cumulative: cumulative,
                    paid,
                    shortfall,
                }),
                Ok(credited_cumulative) => AdmitOutcome::Paid(WorkPaid {
                    credited_cumulative,
                }),
                Err(error) => {
                    let refusal = Refusal::from(error);
                    AdmitOutcome::Refused(WorkRefused {
                        grant: None,
                        code: refusal.code.code() as i32,
                        reason: refusal.reason,
                    })
                }
            }),
        }
    }
}

/// What a finalized source says about a proposal's anchor block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorCertification {
    /// The source holds a certified block with this height and payload.
    Certified,
    /// The source's certified block at this height has another payload.
    NotCertified,
    /// No source answered for this height; the proposal may be retried.
    Unavailable,
    /// The source lookup exceeded its deadline.
    TimedOut,
}

fn anchor_timeout() -> WireStatus {
    WireStatus::deadline_exceeded("The provider timed out waiting for the proposal anchor.")
}

/// `NotAdmitting` is retryable for [`EndpointError::CatchingUp`]'s
/// reason and no other: a channel that admits no new work now may admit
/// it the moment a fresh readiness decision lands, and nothing about the
/// proposal is wrong.
const fn endpoint_refusal(error: EndpointError) -> WorkRefusal {
    match error {
        EndpointError::CatchingUp
        | EndpointError::NotAdmitting
        | EndpointError::ObservationStale => WorkRefusal::NotReady,
        _ => WorkRefusal::Unavailable,
    }
}

impl WorkHandler for WorkService {
    async fn agree_close(
        &self,
        request: hellas_rpc::pb::work::AgreeCloseRequest,
        context: hellas_wire::TransportContext,
    ) -> Result<
        impl Into<hellas_rpc::call::WithTrailer<hellas_rpc::pb::work::AgreeCloseResponse>> + Send,
        hellas_wire::WireStatus,
    > {
        let _ = context;
        let denied = || {
            WireStatus::new(
                hellas_wire::WireCode::FailedPrecondition,
                "consent does not match the channel's finalized state",
            )
        };
        let other =
            crate::work_close::AgreedConsent::decode(&request.consent).ok_or_else(denied)?;
        let _changed = self.endpoint.announce();
        let mut endpoint = self.endpoint().await.map_err(|_| denied())?;
        if !request
            .route
            .is_some_and(|r| r.selects_payment(endpoint.state().channel().id()))
        {
            return Err(denied());
        }
        let consent = endpoint
            .agree_close(Some(&other))
            .await
            .map_err(|_| denied())?;
        Ok(hellas_rpc::pb::work::AgreeCloseResponse {
            consent: consent.encode(),
        })
    }

    async fn get_standing(
        &self,
        _request: hellas_rpc::pb::work::GetStandingRequest,
        _context: TransportContext,
    ) -> Result<
        impl Into<hellas_rpc::call::WithTrailer<hellas_rpc::pb::work::GetStandingResponse>> + Send,
        WireStatus,
    > {
        use hellas_rpc::pb::work::GetStandingResponse;
        Ok(GetStandingResponse::refused(WorkRefused {
            code: WorkRefusalCode::Invalid as i32,
            reason: "GetStanding requires grant funding".into(),
            grant: None,
        }))
    }

    async fn accept_work(
        &self,
        request: AcceptWorkRequest,
        _context: TransportContext,
    ) -> Result<impl Into<hellas_rpc::call::WithTrailer<AcceptWorkResponse>> + Send, WireStatus>
    {
        self.accept(&request, None).await
    }

    async fn stream_result(
        &self,
        request: StreamResultRequest,
        context: TransportContext,
    ) -> Result<PaidResultStream, WireStatus> {
        Ok(self.result_stream(request, context))
    }

    /// Paid work is not cancelled: its payment requires the complete
    /// durable terminal result.
    async fn cancel_work(
        &self,
        _request: hellas_rpc::pb::work::CancelWorkRequest,
        _context: TransportContext,
    ) -> Result<
        impl Into<hellas_rpc::call::WithTrailer<hellas_rpc::pb::work::CancelWorkResponse>> + Send,
        WireStatus,
    > {
        use hellas_rpc::pb::work::CancelWorkResponse;
        Ok(CancelWorkResponse::refused(WorkRefused {
            code: WorkRefusalCode::Invalid as i32,
            reason: "CancelWork requires grant funding".into(),
            grant: None,
        }))
    }

    async fn admit_certificate(
        &self,
        request: AdmitCertificateRequest,
        _context: TransportContext,
    ) -> Result<impl Into<hellas_rpc::call::WithTrailer<AdmitCertificateResponse>> + Send, WireStatus>
    {
        Ok(self.credit(&request).await)
    }
}

/// Reads a `work_id` from exactly its 32 bytes.
fn work_id_bytes(bytes: &[u8]) -> Option<Digest> {
    <[u8; Digest::LEN]>::try_from(bytes)
        .ok()
        .map(Digest::from_bytes)
}

// ── The client ────────────────────────────────────────────────────────

/// What a client wants done, before it is an authorization.
///
/// The two things a proposal actually chooses. Everything else in the
/// authorization is derived from the channel, the policy, and this
/// bundle by [`crate::model::work::propose_authorization`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobProposal {
    /// The inputs the job runs on.
    pub prepared_input: PreparedInvocation,
}

/// Why a client could not complete one acceptance exchange.
#[derive(Debug, thiserror::Error)]
pub enum ProposeError {
    #[error(transparent)]
    Content(#[from] hellas_store::content::Error),
    /// The shared client endpoint is unavailable.
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
    /// The provider refused.
    #[error("the provider refused as {refusal}: {reason}")]
    Refused {
        /// Which of the six answers came back.
        refusal: WorkRefusal,
        /// The provider's diagnostic text, unchecked and uncovered by
        /// any digest.
        reason: String,
    },
    /// The response was not one of the shapes the service defines.
    #[error("the provider's response has no readable {0}")]
    Malformed(&'static str),
    /// An acceptance was applied with no proposal outstanding.
    #[error("there is no proposal for this acceptance to answer")]
    NoOpenJob,
    /// A job is already past proposal, so the channel has no room for
    /// another.
    #[error("a job is already {phase} on this channel")]
    JobInFlight {
        /// How far the job in flight has got.
        phase: JobPhase,
    },
    /// A proposal is outstanding and this one is not it.
    #[error("a different proposal is already outstanding on this channel")]
    Conflict,
    /// A private-record rule refused the proposal.
    #[error(transparent)]
    Record(#[from] PaidWorkError),
    /// A readiness rule refused the proposal.
    #[error(transparent)]
    Setup(#[from] WorkSetupError),
    /// The store refused the step, or could not take it.
    #[error(transparent)]
    Store(#[from] WorkStoreError),
    /// The call did not complete.
    #[error("the work call failed: {0}")]
    Transport(#[from] WireStatus),
}

/// The client half of the acceptance exchange.
///
/// It owns one channel's store and proposes on that channel alone.
impl PaidEndpoint {
    /// Reopens accounting and close duties without requiring an open channel.
    pub fn recover(store: ChannelStore, signer: Secp256k1Signer) -> Result<Self, EndpointError> {
        Ok(Self::close_only(CloseEndpoint::new(store, signer)?))
    }

    /// Reconstructs the upload content a retained job still needs from this
    /// channel's durable upload store.
    ///
    /// `None` when the job is not retained or its upload never completed.
    /// That is unresolved work, not an empty program: a caller must report
    /// it rather than upload a fabricated root.
    ///
    /// # Errors
    ///
    /// Whatever [`ChannelStore::recoverable_content`] refuses.
    pub fn retained_content(
        &self,
        work_id: Digest,
    ) -> Result<
        Option<(
            hellas_store::content::LocalStore,
            hellas_store::content::Scope,
        )>,
        WorkStoreError,
    > {
        self.store.recoverable_content(work_id)
    }

    /// Returns the request that proposes this job, making it durable
    /// first.
    ///
    /// The signature is committed before this returns it — in the same
    /// record that burns the nonce carrying it — so a request in the
    /// caller's hand is a request the store already accounts for. A
    /// crash before that commit leaves nothing: nothing was released,
    /// so the nonce was never spent, and the retry proposes the same
    /// job at the same number.
    ///
    /// A matching outstanding proposal returns its retained bytes. Use
    /// [`Self::resume_proposal`] to retry a known job after the configured
    /// execution policy has changed. Other proposals receive fresh nonces.
    ///
    /// # Errors
    ///
    /// [`ProposeError::JobInFlight`] once a job is past
    /// proposal, [`ProposeError::Conflict`] when a different proposal is
    /// outstanding, and the record, readiness, and store errors the
    /// proposal itself raises.
    async fn propose_owned(
        &mut self,
        proposal: &JobProposal,
        content: &(
            hellas_store::content::LocalStore,
            hellas_store::content::Scope,
        ),
        cancellation: &admission::Cancellation,
        proposed: Option<&AtomicBool>,
        now: SystemTime,
    ) -> Result<AcceptWorkRequest, ProposeError> {
        self.observation.check(now)?;
        let (cursor_height, payload) = self.state().cursor();
        let ready = self
            .ready
            .as_ref()
            .ok_or(EndpointError::NotAdmitting)?
            .clone();
        let policy = ready.invocation_policy();

        let mut retry = None;
        for job in self
            .state()
            .jobs_paid_by(self.state().side())
            .filter(|job| job.phase() == JobPhase::HalfSigned)
        {
            let retained = *job.authorization();
            let rebuilt = crate::job::propose(
                self.state().channel(),
                retained.worker,
                policy,
                ready.fixed_price(),
                &proposal.prepared_input,
                retained.proposal_nonce,
                retained.anchor,
            )?;
            if rebuilt != retained {
                continue;
            }
            retry = Some(job.work_id());
            break;
        }

        if let Some(id) = retry {
            if let Some(proposed) = proposed {
                proposed.store(true, Ordering::Release);
            }
            return self.resume_proposal(id).await;
        }

        if self.state().job_book().pending_proposal().is_some() {
            return Err(ProposeError::Conflict);
        }

        // Nonces form a durable high-water mark. Accepted executions overlap; acceptance proposals wait for a reply.
        // No crash or reordered response can make
        // the sequence move backwards or reuse a number.
        let proposal_nonce = self
            .state()
            .proposal_nonce_high_water(self.state().side())
            .saturating_add(1);
        let authorization = crate::job::propose(
            self.state().channel(),
            self.state().side().other(),
            policy,
            ready.fixed_price(),
            &proposal.prepared_input,
            proposal_nonce,
            WorkAnchor {
                height: hellas_kernel::BlockHeight::new(cursor_height),
                payload: hellas_kernel::PayloadHash::from_bytes(payload),
            },
        )?;
        crate::job::check_authorization(
            self.state().channel(),
            &authorization,
            policy,
            ready.fixed_price(),
            cursor_height,
        )?;
        let facts = crate::job::check_paid_input(
            self.state().channel(),
            &authorization,
            policy,
            &proposal.prepared_input,
        )?;
        ready.check_caught_up(cursor_height)?;
        self.state()
            .check_capacity(authorization.worker.other(), authorization.price)
            .map_err(WorkStoreError::from)?;
        let prepared_input = proposal
            .prepared_input
            .canonical_bytes()
            .map_err(PaidWorkError::from)?;
        let work_id = work_id(self.state().channel(), &authorization);

        let result = async {
            // Keep this preparation polled until its Core effects have handed
            // ownership back, then cancel before creating a signed proposal.
            self.retain_proposal(
                work_id,
                &authorization,
                &proposal.prepared_input,
                policy,
                facts,
                content,
            )
            .await?;
            if cancellation.is_cancelled() {
                return Err(ProposeError::Content(hellas_store::content::Error::Denied));
            }
            if let Some(proposed) = proposed {
                proposed.store(true, Ordering::Release);
            }
            let signature = self.signer.sign(
                self.state()
                    .channel()
                    .job_consent(work_id, self.state().side()),
            );
            self.store
                .commit(
                    ChannelRecord::JobProposed {
                        authorization,
                        client_signature: signature,
                        prepared_input: prepared_input.clone().into(),
                    },
                    &Secp256k1Verifier::new(),
                )
                .await?;
            Ok(wire_request(&authorization, signature, prepared_input))
        }
        .await;
        if result.is_err()
            && self.store.settle().await.is_ok()
            && self.state().job_by_id(work_id).is_none()
            && let Ok((_, scope)) = self.store.invocation_content(work_id)
            && let hellas_store::content::ScopeKind::Work { reservation, .. } = scope.kind
        {
            // The owned endpoint writer excludes any successor until cleanup
            // finishes.
            self.store
                .discard_unaccepted_content(work_id, reservation)
                .await?;
        }
        result
    }

    #[cfg(test)]
    async fn propose(
        &mut self,
        proposal: &JobProposal,
        content: &(
            hellas_store::content::LocalStore,
            hellas_store::content::Scope,
        ),
    ) -> Result<AcceptWorkRequest, ProposeError> {
        self.propose_owned(
            proposal,
            content,
            &admission::Cancellation::new(),
            None,
            crate::test_support::current(),
        )
        .await
    }

    /// Load a retained input without retaining its encoded transcript as well.
    pub async fn load_retained_input(&mut self, work: Digest) -> Result<(), WorkStoreError> {
        self.store.load_retained_input(work).await
    }

    /// Load a retained transcript after rechecking the caller's original input.
    pub async fn load_retained_transcript(
        &mut self,
        work: Digest,
        input: &PreparedInvocation,
    ) -> Result<(), WorkStoreError> {
        let job = self
            .state()
            .job_by_id(work)
            .ok_or(ChannelStateError::Malformed)?;
        let (_, facts) = self
            .state()
            .accepted_facts(job, input)
            .map_err(ChannelStateError::from)?;
        self.store
            .load_retained_transcript(work, facts.max_spool_bytes, false)
            .await
    }

    /// Resend a half-signed proposal exactly as retained, including the
    /// original policy and deadlines. No nonce or new signature is created.
    ///
    /// # Errors
    /// Returns [`ProposeError::NoOpenJob`] for an unknown job and
    /// [`ProposeError::JobInFlight`] if the provider already co-signed it.
    pub async fn resume_proposal(
        &mut self,
        work_id: Digest,
    ) -> Result<AcceptWorkRequest, ProposeError> {
        self.store.load_retained_content(work_id).await?;
        let job = self
            .state()
            .job_by_id(work_id)
            .ok_or(ProposeError::NoOpenJob)?;
        if job.phase() != JobPhase::HalfSigned {
            return Err(ProposeError::JobInFlight { phase: job.phase() });
        }
        let request = wire_request(
            job.authorization(),
            job.client_signature(),
            job.prepared_input().to_vec(),
        );
        self.mark_proposal_pending(work_id).await?;
        Ok(request)
    }

    async fn mark_proposal_pending(&mut self, work_id: Digest) -> Result<(), ProposeError> {
        if self
            .state()
            .job_book()
            .pending_proposal()
            .is_some_and(|held| held != work_id)
        {
            return Err(ProposeError::Conflict);
        }
        self.store
            .commit(
                ChannelRecord::ProposalExchange {
                    work_id,
                    pending: true,
                },
                &Secp256k1Verifier::new(),
            )
            .await?;
        Ok(())
    }

    /// Applies one provider answer, and returns the accepted `work_id`.
    ///
    /// The co-signature is committed before this returns, and the store
    /// is what verifies it against the provider key over the retained
    /// job's own digest. A crash before that commit leaves the proposal
    /// half-signed and the client's retry re-sends the retained request;
    /// the provider's answer to the retry is the same signature.
    ///
    /// # Errors
    ///
    /// [`ProposeError::Refused`] for a refusal, [`ProposeError::NoOpenJob`]
    /// with nothing outstanding, [`ProposeError::Malformed`] for a
    /// response this service does not define, and
    /// [`ProposeError::Store`] when the signature is not the provider's
    /// or the store will not take it.
    pub async fn accepted(
        &mut self,
        response: &AcceptWorkResponse,
    ) -> Result<Digest, ProposeError> {
        let (work_id, signature) = match response.outcome.as_ref() {
            Some(Outcome::Accepted(accepted)) => (
                work_id_bytes(&accepted.work_id).ok_or(ProposeError::Malformed("work id"))?,
                signature(&accepted.provider_signature)
                    .ok_or(ProposeError::Malformed("provider signature"))?,
            ),
            Some(Outcome::Refused(refused)) => {
                let refusal = WorkRefusal::from_code(refused.code)
                    .ok_or(ProposeError::Malformed("refusal code"))?;
                let work_id = self
                    .state()
                    .job_book()
                    .pending_proposal()
                    .ok_or(ProposeError::NoOpenJob)?;
                self.store
                    .commit(
                        ChannelRecord::ProposalExchange {
                            work_id,
                            pending: false,
                        },
                        &Secp256k1Verifier::new(),
                    )
                    .await?;
                return Err(ProposeError::Refused {
                    refusal,
                    reason: refused.reason.clone(),
                });
            }
            None => return Err(ProposeError::Malformed("outcome")),
        };
        if self
            .state()
            .job_book()
            .pending_proposal()
            .is_some_and(|pending| pending != work_id)
        {
            return Err(ProposeError::Conflict);
        }
        self.state()
            .job_by_id(work_id)
            .ok_or(ProposeError::NoOpenJob)?;
        self.store
            .commit(
                ChannelRecord::JobAccepted {
                    work_id,
                    provider_signature: signature,
                },
                &Secp256k1Verifier::new(),
            )
            .await?;
        Ok(work_id)
    }
}

impl PaidEndpoint {
    /// Signs the close start that spends this channel's certificate,
    /// and retains its exact bytes before returning them.
    ///
    /// The client's half of the same step, and it is not optional
    /// symmetry. A provider that stops answering leaves the client's
    /// funded edge locked up, and the only thing that unlocks
    /// it is a close this client opens itself. The certificate it
    /// carries is the client's own last payment, because opening below
    /// what one has already signed for is what its understatement penalty
    /// exists to punish — and the client is the party that would be
    /// punished for it.
    ///
    /// A job this client holds no result for cannot be paid for once the
    /// start is signed, so it ends first, as expired at the cursor — the
    /// same ending a contest gives it. That is what lets a client close a
    /// channel whose provider died mid-job instead of waiting out the
    /// job's terminal deadline. A job holding a result is still the
    /// client's to verify and pay, so it keeps the channel open.
    ///
    /// Everything else is [`PaidEndpoint::prepare_close`]'s: the
    /// store takes the bytes before they are returned, a start that
    /// can still be included is offered again rather than replaced,
    /// and the record is what shuts this channel to new work.
    ///
    /// # Errors
    ///
    /// [`CloseError::Store`] when a job holding a result is still open, a
    /// contest is already live, or the store refuses the record, and the
    /// window errors [`close_start`] raises.
    pub async fn prepare_close(&mut self) -> Result<Move, CloseError> {
        crate::work_close::prepare_start(&mut self.store, &self.signer).await
    }

    /// Applies one certified read and resubmits this endpoint's retained
    /// close start if it has not landed.
    ///
    /// # Errors
    ///
    /// [`CatchUpError`] when the store refuses the read or the sink
    /// will not take the transaction.
    pub async fn advance_close<T>(
        &mut self,
        observed: &ObservedChannel<'_>,
        sink: &T,
        now: SystemTime,
    ) -> Result<CloseProgress, CatchUpError>
    where
        T: TxSink + ?Sized,
    {
        self.note_advance(observed, now);
        advance_close(observed, sink, self, &Secp256k1Verifier::new(), now).await
    }

    async fn witness_result(
        &mut self,
        work_id: Digest,
        result: &[u8],
        signature_bytes: &[u8],
    ) -> Result<(), DeliverError> {
        if self.state().channel().payment_terms().side[self.state().side().other().index()]
            .penalty
            .violation
            == 0
        {
            return Ok(());
        }
        let record = <WorkResult as PrivateRecord>::decode(result)?;
        if record.work_id != work_id {
            return Err(DeliverError::Malformed("signed result work ID"));
        }
        let signature =
            signature(signature_bytes).ok_or(DeliverError::Malformed("provider signature"))?;
        self.store
            .commit(
                ChannelRecord::ResultWitnessed {
                    signed: hellas_kernel::SignedWorkResult {
                        result: record,
                        signature,
                    },
                },
                &Secp256k1Verifier::new(),
            )
            .await?;
        Ok(())
    }

    /// Accepts a complete stream only after its EOF, trailer and signed result verify.
    async fn receive_stream(
        &mut self,
        work_id: Digest,
        ready: &ReadyChannel,
        delivered: &ResultTranscript,
        input: &PreparedInvocation,
    ) -> Result<Delivery, DeliverError> {
        bind(ready, &self.store, &self.signer)?;
        self.state()
            .job_by_id(work_id)
            .ok_or(DeliverError::NoSuchJob)?;
        if ready.invocation_policy()
            != self
                .ready
                .as_ref()
                .ok_or(EndpointError::NotAdmitting)?
                .invocation_policy()
        {
            return Err(DeliverError::Policy);
        }
        ready.check_caught_up(self.state().cursor().0)?;
        let result = <WorkResult as PrivateRecord>::decode(&delivered.result)?;
        let signature = signature(&delivered.provider_signature)
            .ok_or(DeliverError::Malformed("provider signature"))?;
        self.store
            .commit_with_input(
                ChannelRecord::JobResult {
                    work_id,
                    result,
                    provider_signature: signature,
                    transcript: delivered.transcript.clone().into(),
                },
                Some(input),
                &Secp256k1Verifier::new(),
            )
            .await?;
        Ok(Delivery {
            result,
            signature,
            transcript: delivered.transcript.clone().into(),
        })
    }

    /// Signs the request that asks for one job's plaintext on one
    /// connection.
    ///
    /// Nothing durable is written and nothing is spent: the signature
    /// says who is asking and where, and it authorises a release the
    /// provider commits for itself. Made again on the same connection
    /// it is the same bytes; made on another it is a different request,
    /// because the exporter it covers is that connection's.
    ///
    /// # Errors
    ///
    /// [`DeliverError::NoSuchJob`] when no open job carries this
    /// `work_id`.
    pub fn request_delivery(
        &self,
        work_id: Digest,
        exporter: &[u8; 32],
    ) -> Result<StreamResultRequest, DeliverError> {
        self.state()
            .job_by_id(work_id)
            .ok_or(DeliverError::NoSuchJob)?;
        let signature = self.signer.sign(signing_hash(delivery_request_digest(
            self.state().channel(),
            work_id,
            exporter,
        )));
        Ok(StreamResultRequest {
            route: Some(hellas_rpc::pb::work::WorkRoute::payment(
                self.state().channel().id(),
            )),
            work_id: work_id.as_bytes().to_vec(),
            client_signature: signature.as_bytes().to_vec(),
        })
    }

    /// Durably records authenticated invocation verification before payment.
    /// The store rechecks the exact input, signed output and stop rule.
    pub async fn verified(
        &mut self,
        work_id: Digest,
        input: &PreparedInvocation,
    ) -> Result<(), DeliverError> {
        self.state()
            .job_by_id(work_id)
            .ok_or(DeliverError::NoSuchJob)?;
        self.store
            .commit_with_input(
                ChannelRecord::ResultVerified { work_id },
                Some(input),
                &Secp256k1Verifier::new(),
            )
            .await?;
        Ok(())
    }

    /// Permanently rejects this signed result, retaining only evidence digests.
    pub async fn rejected(
        &mut self,
        work_id: Digest,
        evidence_digest: Digest,
    ) -> Result<(), DeliverError> {
        let job = self
            .state()
            .job_by_id(work_id)
            .ok_or(DeliverError::NoSuchJob)?;
        let (result, _) = job.result().ok_or(DeliverError::NoSuchJob)?;
        let result_digest = result_digest(self.state().channel(), result);
        self.store
            .commit(
                ChannelRecord::JobTerminated {
                    work_id,
                    outcome: TerminalOutcome::Rejected {
                        result_digest,
                        evidence_digest,
                    },
                },
                &Secp256k1Verifier::new(),
            )
            .await?;
        Ok(())
    }

    // Choose under the same lock that signs the next payment. A cancelled
    // commit can have advanced the channel even when its caller got no result.
    fn next_to_admit(&self, work_id: Digest) -> Digest {
        let state = self.state();
        let payer = state.side();
        if state.highest_signed_cumulative(payer) > self.acknowledged_cumulative
            && !state.signatures_frozen()
            && state
                .job_by_id(work_id)
                .is_some_and(|job| job.phase() == JobPhase::Verified)
            && let Some(previous) = state.last_payment(payer)
        {
            return previous.work_id;
        }
        work_id
    }

    /// Signs the payment for one checked job, and returns the request
    /// that carries it only once it is on the disk.
    ///
    /// This is the only place an [`LaneCert`] is built outside
    /// a test, and neither it nor the binding beside it is a choice:
    /// both come out of [`next_payment`], from this client's previous
    /// signed cumulative and the price its own authorization fixed.
    /// There is nothing here a provider quoted.
    ///
    /// The store then runs [`crate::model::work::validate_payment`]
    /// over the job it recorded itself, so the two signatures below are
    /// made before the store has agreed and released after it has — a
    /// certificate the store refuses is one whose bytes never leave.
    ///
    /// Called again for a job this channel has already paid for, it
    /// returns the retained bytes rather than signing a second
    /// certificate: that is the crash between the commit and the send,
    /// and re-sending is what recovers a lost acknowledgement.
    ///
    /// # Errors
    ///
    /// [`PaymentError::NoSuchJob`] when no open job carries this
    /// `work_id` and no retained payment does either,
    /// [`PaymentError::NotPayable`] before the result exists, and — from
    /// the store — before this client's own match is durable,
    /// [`PaymentError::Record`] when the payment would exceed what this
    /// edge can settle, and [`PaymentError::Store`] for every rule the
    /// store applies — including a payment signed past its deadline.
    pub async fn pay(
        &mut self,
        work_id: Digest,
        now: SystemTime,
    ) -> Result<AdmitCertificateRequest, PaymentError> {
        if let Some(retained) = self.state().payment(work_id) {
            return Ok(admit_request(self.state().channel().id(), &retained));
        }
        if self.state().signatures_frozen() {
            return Err(EndpointError::NotAdmitting.into());
        }
        self.observation.check(now)?;
        let job = self
            .state()
            .job_by_id(work_id)
            .ok_or(PaymentError::NoSuchJob)?;
        let Some((result, result_signature)) = job.result() else {
            return Err(PaymentError::NotPayable { phase: job.phase() });
        };
        let (authorization, result, result_signature) =
            (*job.authorization(), *result, *result_signature);

        let (certificate, binding) = next_payment(
            self.state().channel(),
            &authorization,
            &result,
            self.state()
                .highest_signed_cumulative(authorization.worker.other()),
        )?;
        let binding_signature = self.signer.sign(signing_hash(payment_binding_digest(
            self.state().channel(),
            &binding,
        )));
        let certificate_signature = self
            .signer
            .sign(certificate.digest(self.state().channel().network()));

        self.store
            .commit(
                ChannelRecord::JobTerminated {
                    work_id,
                    outcome: TerminalOutcome::Certified {
                        signed_result: Box::new((result, result_signature)),
                        certificate,
                        binding: Box::new(binding),
                        binding_signature,
                        certificate_signature,
                    },
                },
                &Secp256k1Verifier::new(),
            )
            .await?;
        Ok(AdmitCertificateRequest {
            route: Some(hellas_rpc::pb::work::WorkRoute::payment(
                self.state().channel().id(),
            )),
            certificate: encode_kernel(&certificate),
            binding: binding.encode(),
            binding_signature: binding_signature.as_bytes().to_vec(),
            certificate_signature: certificate_signature.as_bytes().to_vec(),
        })
    }

    /// Reads the provider's acknowledgement of a payment this client
    /// has already made durable.
    ///
    /// Nothing is recorded here, and that is the point: the client's
    /// state was complete before the request left, so this call has
    /// nothing to add and can lose nothing. What it checks is that the
    /// provider credited the amount this client signed — an
    /// acknowledgement of another number is an endpoint whose ledger is
    /// not the one this payment was for.
    ///
    /// # Errors
    ///
    /// [`PaymentError::Refused`] for a refusal,
    /// [`PaymentError::Malformed`] for a response this service does not
    /// define, [`PaymentError::NoSuchJob`] when no retained payment
    /// carries this `work_id`, and [`PaymentError::Acknowledged`] when
    /// the credited amount is not the one signed.
    pub fn acknowledged(
        &self,
        work_id: Digest,
        response: &AdmitCertificateResponse,
    ) -> Result<u64, PaymentError> {
        let Some(terminal) = self.state().terminal_by_id(work_id) else {
            return Err(PaymentError::NoSuchJob);
        };
        let TerminalOutcome::Certified { certificate, .. } = &terminal.outcome else {
            return Err(PaymentError::NoSuchJob);
        };
        let signed = certificate.cumulative;
        let price = terminal.proposal.authorization.price;
        let outcome = response
            .outcome
            .as_ref()
            .ok_or(PaymentError::Malformed("outcome"))?;
        let amount = match outcome {
            AdmitOutcome::Paid(paid) => paid.credited_cumulative,
            AdmitOutcome::SettledShort(settled) => settled.signed_cumulative,
            AdmitOutcome::AwaitingConfirmation(amount) | AdmitOutcome::CooperativeOnly(amount) => {
                *amount
            }
            AdmitOutcome::Refused(refused) => {
                return Err(PaymentError::Refused {
                    refusal: WorkRefusal::from_code(refused.code)
                        .ok_or(PaymentError::Malformed("refusal code"))?,
                    reason: refused.reason.clone(),
                });
            }
        };
        if amount != signed {
            return Err(PaymentError::Acknowledged {
                signed,
                credited: amount,
            });
        }
        match outcome {
            AdmitOutcome::AwaitingConfirmation(_) => {
                Err(PaymentError::AwaitingConfirmation { cumulative: signed })
            }
            AdmitOutcome::CooperativeOnly(_) => {
                Err(PaymentError::CooperativeOnly { cumulative: signed })
            }
            AdmitOutcome::SettledShort(settled) => {
                if settled.shortfall == 0
                    || settled.paid.checked_add(settled.shortfall) != Some(price)
                {
                    return Err(PaymentError::Malformed("settled receipt amounts"));
                }
                Err(PaymentError::SettledShort {
                    cumulative: signed,
                    paid: settled.paid,
                    shortfall: settled.shortfall,
                })
            }
            _ => Ok(signed),
        }
    }
}

/// Signs a verified job's payment and sends it to the provider.
///
/// [`PaidEndpoint::pay`] commits the certificate before sending it. The
/// provider commits its copy before acknowledging it. If either message
/// is lost, retrying sends the same certificate.
///
/// Before signing for another job, this endpoint replays its latest
/// outgoing certificate unless it has checked the acknowledgement.
/// The store lock is released before each RPC.
///
/// # Errors
///
/// Returns [`PaymentError::Transport`] if an RPC fails, or an error from
/// [`PaidEndpoint::pay`] or [`PaidEndpoint::acknowledged`]. If replay
/// fails, the error refers to the preceding payment.
pub async fn admit_payment<T>(
    client: &WorkClientImpl<T>,
    endpoint: &mut ClientService,
    work_id: Digest,
) -> Result<u64, PaymentError>
where
    T: StreamTransport + Clone + Send + Sync,
    T::Error: std::error::Error + Send + Sync + 'static,
    T::Stream: 'static,
{
    loop {
        let (id, request) = endpoint
            .prepare_payment(|payer| payer.next_to_admit(work_id))
            .await?;
        let response = client.admit_certificate(request).await?;
        let mut local = endpoint.client().await?;
        let credited = local.acknowledged(id, &response)?;
        // Retrying an old payment must never lower the acknowledged amount.
        let state = local.state();
        if state
            .payment(id)
            .is_some_and(|p| p.certificate.payer == state.side())
        {
            local.acknowledged_cumulative = local.acknowledged_cumulative.max(credited);
        }
        if id == work_id {
            return Ok(credited);
        }
    }
}

/// Proposes one job over a live transport and applies the answer.
///
/// The whole exchange, in the order the durability rule fixes: commit,
/// send, commit. Nothing between the two commits is retried here — a
/// transport fault leaves a durable half-signed proposal, and calling
/// this again with the same proposal re-sends the retained bytes.
///
/// # Errors
///
/// [`ProposeError::Transport`] when the call does not complete, and
/// whatever [`ClientService::propose`] or [`PaidEndpoint::accepted`]
/// raises.
pub async fn propose_work<T>(
    transport: T,
    endpoint: &mut ClientService,
    proposal: &JobProposal,
    content: &(
        hellas_store::content::LocalStore,
        hellas_store::content::Scope,
    ),
    hints: &hellas_store::content::SourceHints,
    proposed: Option<Arc<AtomicBool>>,
) -> Result<Digest, ProposeError>
where
    T: StreamTransport + Clone + Send + Sync,
    T::Error: std::error::Error + Send + Sync + 'static,
    T::Stream: 'static,
{
    let request = endpoint.propose(proposal, content, proposed).await?;
    content::transfer_proposal(transport, endpoint, request, content, hints).await
}

/// Resend a retained proposal over a live transport and commit its answer.
///
/// # Errors
/// Returns transport errors and errors from [`PaidEndpoint::resume_proposal`]
/// or [`PaidEndpoint::accepted`].
pub async fn resume_work_proposal<T>(
    transport: T,
    endpoint: &mut impl ClientChannel,
    work_id: Digest,
    content: &(
        hellas_store::content::LocalStore,
        hellas_store::content::Scope,
    ),
    hints: &hellas_store::content::SourceHints,
) -> Result<Digest, ProposeError>
where
    T: StreamTransport + Clone + Send + Sync,
    T::Error: std::error::Error + Send + Sync + 'static,
    T::Stream: 'static,
{
    let request = endpoint.client().await?.resume_proposal(work_id).await?;
    content::transfer_proposal(transport, endpoint, request, content, hints).await
}

// ── Wire shapes ───────────────────────────────────────────────────────

fn acceptance_response(result: Result<(Digest, Sig), Refusal>) -> AcceptWorkResponse {
    AcceptWorkResponse {
        outcome: Some(match result {
            Ok((work_id, signature)) => Outcome::Accepted(WorkAccepted {
                provider_signature: signature.as_bytes().to_vec(),
                work_id: work_id.as_bytes().to_vec(),
            }),
            Err(refusal) => Outcome::Refused(WorkRefused {
                grant: None,
                code: refusal.code.code() as i32,
                reason: refusal.reason,
            }),
        }),
    }
}

fn wire_request(
    authorization: &WorkAuthorization,
    client_signature: Sig,
    prepared_input: Vec<u8>,
) -> AcceptWorkRequest {
    AcceptWorkRequest {
        route: Some(hellas_rpc::pb::work::WorkRoute::payment(
            authorization.channel_id,
        )),
        authorization: authorization.encode(),
        client_signature: client_signature.as_bytes().to_vec(),
        prepared_input: encode_reference(ContentRef::new(
            ContentId::hash(&prepared_input),
            prepared_input.len() as u64,
        )),
    }
}

/// Reads a compact secp256k1 signature from exactly its 64 bytes.
///
/// There is no key-kind discriminator to read: the channel's parties are
/// native secp256k1 keys fixed by the payment terms, so a signature of
/// any other shape is not a signature this channel could verify.
fn signature(bytes: &[u8]) -> Option<Sig> {
    <[u8; Sig::LENGTH]>::try_from(bytes)
        .ok()
        .map(Sig::from_bytes)
}
