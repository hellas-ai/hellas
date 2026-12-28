//! Durable operations: submit a job under a caller's ID, read or resume it, and
//! settle the channel that paid for it.
//!
//! One supervised task owns each submission. An [`Operation`] only observes it:
//! dropping the handle detaches the reader, and never cancels, pays or reports.
use super::invoke::Run;
use super::operations::{self, Completion, Row, fixed};
use super::{Error, GrantTarget, Node, PaidTarget, PaidTargetSpec, PaidTargetState};
use super::{ProviderAddress, Result, Target};
use crate::execution::{
    AttemptError, Completed, ExecutionAttempt, ExecutionError, ExecutionFacts, ExecutionObservers,
    Payment, RequestStopped, Stop, Terminal, before_proposal, check_deadline, stop_on, within,
};
use crate::gateway_work::{OUTPUT_BUFFER_BYTES, OUTPUT_BUFFER_EVENTS, WorkRequest};
use crate::gateway_work::{emit, response_stream};
use crate::job::Job;
use crate::paid_client::{
    self, FinalizedChannelSettlement, PaidClientError, PaidWorkOptions, PaidWorkSession,
    SessionOpenMode,
};
use crate::transact::PurchaseError;
use commonware_runtime::{Clock as _, Supervisor as _};
use futures::StreamExt as _;
use hellas_auth::{
    Digest,
    authority::{GrantId, PrincipalId, ResourceId},
};
use hellas_channel::model::bundle::SetupId;
use hellas_channel::work::admission::Cancellation;
use hellas_client::ApplePolicy;
use hellas_kernel::NetworkId;
use hellas_private::StoreLocation;
use hellas_rpc::{Assurance, OutputEventEnvelope};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};
use tokio::sync::{Semaphore, mpsc, watch};

/// How long a stopped local job may take to leave its executor.
const LOCAL_TEARDOWN: Duration = Duration::from_secs(90);
const CANCEL_POLL: Duration = Duration::from_millis(20);

/// The protocol's own identity for accepted work.
pub type WorkId = Digest;

/// The caller's limits on one submission. None changes a signed job's terms.
#[derive(Default)]
pub struct RunOptions {
    /// Bounds everything up to [`Operation::report_delivered`].
    pub deadline: Option<SystemTime>,
    pub stop: Option<Stop>,
    pub observers: ExecutionObservers,
    /// Keep only the result's metadata, so it cannot be handed over twice. An
    /// ID keeps the choice it was reserved with, and selecting one retains.
    pub discard_result: bool,
}

/// Signed output received in order. Only completion verifies the whole result.
#[derive(Clone, Debug)]
pub struct VerifiedPrefix {
    /// Absent for local work, which no provider accepts.
    pub work: Option<WorkId>,
    pub envelope: OutputEventEnvelope,
}

#[expect(
    clippy::large_enum_variant,
    reason = "output is the common event; boxing would allocate for each"
)]
pub enum Event {
    Accepted(WorkId),
    Output(VerifiedPrefix),
    Completed(Box<Completed>),
}

/// What a cancellation is known to have done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelOutcome {
    StoppedBeforeProposal,
    /// The provider or the local executor confirmed that the work stopped.
    Cancelled,
    /// The proposal may have left, so collection and payment continue.
    Collecting,
    AlreadyTerminal,
}

type Finished = (Result<Completed>, Option<ExecutionAttempt>);

/// One reader of a submission. It holds the operation's only writer once the
/// work ends, so another submission of the same ID is refused until it drops.
pub struct Operation {
    id: super::OperationId,
    node: Node,
    events: Option<futures::stream::BoxStream<'static, Result<Event>>>,
    task: Option<tokio::task::JoinHandle<Finished>>,
    outcome: Option<Result<Completed>>,
    attempt: Option<ExecutionAttempt>,
    delivered: bool,
    cancel: Arc<Cancellation>,
    proposed: Arc<AtomicBool>,
    /// How long a proposed job may take to confirm that it stopped.
    grace: Duration,
    /// When the caller gives up. The work's own task and duties outlive it.
    deadline: Option<SystemTime>,
}

impl Operation {
    /// A retained result, handed over again without running anything.
    fn replayed(
        node: &Node,
        id: super::OperationId,
        completed: Completed,
        attempt: ExecutionAttempt,
    ) -> Self {
        Self {
            id,
            node: node.clone(),
            events: None,
            task: None,
            outcome: Some(Ok(completed)),
            attempt: Some(attempt),
            delivered: false,
            cancel: Arc::new(Cancellation::new()),
            proposed: Default::default(),
            grace: Duration::ZERO,
            deadline: None,
        }
    }

    pub fn id(&self) -> super::OperationId {
        self.id
    }

    /// The next signed output, then the completion once, then `None`. A reader
    /// that falls behind gets [`Error::Lagged`] and may still take the
    /// completion.
    pub async fn next(&mut self) -> Result<Option<Event>> {
        let (node, deadline) = (self.node.clone(), self.deadline);
        if let Some(events) = &mut self.events {
            if let Some(event) = by_deadline(&node, deadline, events.next()).await? {
                return event.map(Some);
            }
            self.events = None;
        }
        by_deadline(&node, deadline, self.finish()).await?;
        let Some(outcome) = self.outcome.take() else {
            return Ok(None);
        };
        let completed = outcome?;
        self.delivered = true;
        Ok(Some(Event::Completed(Box::new(completed))))
    }

    /// Wait for the completion, discarding any output not yet read.
    pub async fn result(&mut self) -> Result<Completed> {
        self.events = None;
        let (node, deadline) = (self.node.clone(), self.deadline);
        by_deadline(&node, deadline, self.finish()).await?;
        let completed = self.outcome.take().ok_or(Error::Consumed)??;
        self.delivered = true;
        Ok(completed)
    }

    /// Record that the caller has kept the completion this handle gave it.
    pub async fn report_delivered(&mut self) -> Result<()> {
        if !self.delivered {
            return Err(Error::Undelivered);
        }
        if let Some(attempt) = &mut self.attempt {
            by_deadline(&self.node, self.deadline, attempt.reported()).await??;
        }
        Ok(())
    }

    /// Ask the work to stop and say what that achieved. The outcome, including
    /// a stop, still arrives through [`Self::next`] or [`Self::result`].
    pub async fn cancel(&mut self) -> Result<CancelOutcome> {
        if self.task.as_ref().is_none_or(|task| task.is_finished()) {
            return Ok(CancelOutcome::AlreadyTerminal);
        }
        self.cancel.cancel();
        let (node, proposed, grace) = (self.node.clone(), self.proposed.clone(), self.grace);
        let continues = async move {
            while !proposed.load(Ordering::Acquire) {
                node.context().sleep(CANCEL_POLL).await;
            }
            node.context().sleep(grace).await;
        };
        tokio::select! {
            biased;
            () = self.finish() => {}
            () = continues => return Ok(CancelOutcome::Collecting),
        }
        let stopped = matches!(
            &self.outcome,
            Some(Err(Error::Execution(error)))
                if matches!(**error, ExecutionError::Stopped(RequestStopped::Disconnected))
        );
        Ok(match (stopped, self.proposed.load(Ordering::Acquire)) {
            (true, false) => CancelOutcome::StoppedBeforeProposal,
            (true, true) => CancelOutcome::Cancelled,
            (false, _) => CancelOutcome::AlreadyTerminal,
        })
    }

    async fn finish(&mut self) {
        if let Some(task) = &mut self.task {
            let (outcome, attempt) = task.await.unwrap_or_else(|error| {
                let error = Error::Unavailable(format!("operation task failed: {error}"));
                (Err(error), None)
            });
            (self.task, self.outcome, self.attempt) = (None, Some(outcome), attempt);
        }
    }
}

/// One retained channel of this node's owner, and how to reach its chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelRef {
    /// Two chains may share a network name but never this key.
    chain: String,
    network: NetworkId,
    owner: PrincipalId,
    provider: ProviderAddress,
    setup_id: SetupId,
    channel_id: Digest,
    price: u64,
    assurance: Assurance,
    trust: (Assurance, ApplePolicy),
    validators: Vec<String>,
}

impl ChannelRef {
    pub fn network(&self) -> NetworkId {
        self.network
    }

    pub fn owner(&self) -> PrincipalId {
        self.owner
    }

    pub fn provider(&self) -> ProviderAddress {
        self.provider
    }

    pub fn setup_id(&self) -> SetupId {
        self.setup_id
    }

    pub fn channel_id(&self) -> Digest {
        self.channel_id
    }

    pub fn price(&self) -> u64 {
        self.price
    }

    /// The assurance the provider's retained enrollment carries.
    pub fn assurance(&self) -> Assurance {
        self.assurance
    }

    /// Reach the chain through these validators, without saving them.
    pub fn with_validators(mut self, validators: Vec<String>) -> Self {
        self.validators = validators;
        self
    }

    /// Require this trust of the retained enrollment before settling.
    pub fn with_trust(mut self, assurance: Assurance, policy: ApplePolicy) -> Self {
        self.trust = (assurance, policy);
        self
    }
}

/// A newer resolution replaces only the exact route used for recovery.
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Route {
    Paid(ProviderAddress, String),
    Grant(ProviderAddress, NetworkId, GrantId, ResourceId),
}

enum Held {
    Paid(Row),
    Grant(StoreLocation, Row),
}

impl Held {
    fn row(&self) -> &Row {
        let (Self::Paid(row) | Self::Grant(_, row)) = self;
        row
    }

    fn is_paid(&self) -> bool {
        matches!(self, Self::Paid(_))
    }

    async fn reopen(&self, node: &Node) -> Result<ExecutionAttempt> {
        // Once the opening lock is held, finish any promotion or handoff
        // under the lifecycle guard before allowing shutdown to proceed.
        let (locked, acquired) = tokio::sync::oneshot::channel();
        let mut owning = Box::pin(
            operations::OPENING.scope(std::cell::Cell::new(Some(locked)), self.own(node, false)),
        );
        tokio::select! {
            biased;
            result = &mut owning => result,
            _ = acquired => owning.await,
            () = node.shutdown_cancelled() => Err(Error::Unavailable("node is shutting down".into())),
        }
    }

    async fn own(&self, node: &Node, create: bool) -> Result<ExecutionAttempt> {
        Ok(match self {
            Self::Paid(row) => ExecutionAttempt::purchase(node.chain(), row, create).await?,
            Self::Grant(channels, row) => ExecutionAttempt::grant(channels, row, create).await?,
        })
    }
}

impl Node {
    /// [`Self::submit_with`] without a deadline, stop or observers.
    pub async fn submit(
        &self,
        id: super::OperationId,
        target: Target,
        job: Job,
    ) -> Result<Operation> {
        self.submit_with(id, target, job, RunOptions::default())
            .await
    }

    /// Run `job` at `target` as the operation `id`. Its record is claimed
    /// before this returns, so an ID bound to other terms is refused with
    /// nothing sent. An ID that already finished is replayed, and one that is
    /// unresolved is reconciled and reported, never bought again. Local work
    /// leaves no record: its ID lasts as long as the handle.
    pub async fn submit_with(
        &self,
        id: super::OperationId,
        target: Target,
        job: Job,
        options: RunOptions,
    ) -> Result<Operation> {
        // A stopped node or caller must not reserve the ID first.
        let open = self.enter_open().await?;
        let cancel = Arc::new(Cancellation::new());
        let caller = options.stop.clone();
        let stop = self.stopped_by(&cancel, caller);
        let claim = self.claim(id, &target, &job, true, options.discard_result);
        let attempt = before_proposal(self.context(), options.deadline, &stop, None, claim)
            .await
            .map_err(ExecutionError::from)??;
        self.supervise(open, id, target, job, attempt, options, (cancel, stop))
    }

    /// A stop for one submission, by its handle, its caller or this node.
    fn stopped_by(&self, cancel: &Arc<Cancellation>, caller: Option<Stop>) -> Stop {
        let (cancel, node) = (cancel.clone(), self.shutdown_stop());
        let caller = caller.unwrap_or_else(|| stop_on(std::future::pending()));
        stop_on(async move {
            tokio::select! {
                () = cancel.cancelled() => {}
                () = node => {}
                () = caller => {}
            }
        })
    }

    /// The local facts of one of this owner's operations, changing nothing.
    pub async fn operation(&self, id: super::OperationId) -> Result<Option<ExecutionFacts>> {
        let found = self.lookup(id).await?;
        Ok(found.map(|(held, completion)| ExecutionFacts::of(held.row(), completion.as_ref())))
    }

    /// Finish what `id` already owes: record its acceptance, refusal or
    /// outcome, and pay for a verified result. This never proposes work. Grant
    /// work must be asked of a target this node has resolved.
    pub async fn recover(&self, id: super::OperationId) -> Result<ExecutionFacts> {
        let _open = self.enter_open().await?;
        let held = self.held(id).await?;
        let mut attempt = held.reopen(self).await?;
        self.cancel_on_shutdown(async {
            let facts = attempt.inspect().await?;
            let settled = facts.terminal != Terminal::Unknown && facts.payment != Payment::Pending;
            match &held {
                _ if !facts.channel_bound => Ok(facts),
                Held::Paid(_) if settled => Ok(facts),
                Held::Paid(row) => self.recover_paid(row, &mut attempt).await,
                // Its channel may still hold an outcome recorded only here.
                Held::Grant(_, row) => match self.grant_target(row) {
                    Err(_) if settled => Ok(facts),
                    target => self.recover_grant(&target?, &mut attempt).await,
                },
            }
        })
        .await
    }

    /// Run `work` while this node stays open, and make shutdown wait for it.
    pub(super) async fn until_shutdown<T>(
        &self,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let _open = self.enter_open().await?;
        self.cancel_on_shutdown(work).await
    }

    async fn cancel_on_shutdown<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::select! {
            () = self.shutdown_cancelled() => {
                Err(Error::Unavailable("node is shutting down".into()))
            }
            result = Box::pin(work) => result,
        }
    }

    async fn recover_paid(
        &self,
        row: &Row,
        attempt: &mut ExecutionAttempt,
    ) -> Result<ExecutionFacts> {
        let target = self.paid_target(row)?;
        let gate = self.scoped_paid_gate(target.durable_chain(), target.provider().node);
        let _gate = gate.lock_owned().await;
        let (options, endpoint, settlement, owner) = target.session_parts().await?;
        let opened = PaidWorkSession::open(
            options,
            endpoint,
            settlement,
            owner,
            SessionOpenMode::Retained,
            Default::default(),
        );
        let mut session = match opened.await {
            // Looking for the channel hands over what a settled one held.
            Err(PaidClientError::NoRetainedChannel) => {
                return Ok(attempt.take_handoff().await?);
            }
            session => session?,
        };
        let facts = attempt.recover_paid(&mut session).await;
        session.shutdown().await;
        Ok(facts?)
    }

    async fn recover_grant(
        &self,
        target: &GrantTarget,
        attempt: &mut ExecutionAttempt,
    ) -> Result<ExecutionFacts> {
        let (facts, unfinished) = attempt.inspect_grant(&target.options).await?;
        if facts.terminal != Terminal::Unknown && !unfinished {
            return Ok(facts);
        }
        let never = stop_on(std::future::pending());
        let lease = target
            .lease(self.context(), None, never)
            .await
            .map_err(ExecutionError::from)?;
        let facts = match lease.channel.session.lock().await.as_mut() {
            Some(session) => attempt.recover_grant(session).await,
            None => Err(ExecutionError::Identity),
        };
        lease.release().await?;
        Ok(facts?)
    }

    /// Drop the retained output and transcript of `id`, keeping its facts.
    pub async fn purge_result(&self, id: super::OperationId) -> Result<()> {
        let _open = self.enter_open().await?;
        let mut attempt = self.held(id).await?.reopen(self).await?;
        Ok(attempt.purge_result().await?)
    }

    /// Hand over the retained result of `id` again, asking no provider.
    pub async fn resume(&self, id: super::OperationId) -> Result<Operation> {
        let _open = self.enter_open().await?;
        let attempt = self.held(id).await?.reopen(self).await?;
        self.replay(id, attempt).await
    }

    async fn replay(&self, id: super::OperationId, attempt: ExecutionAttempt) -> Result<Operation> {
        attempt.check_device(self.producer()?.public_key())?;
        if let Some((completed, _)) = attempt.replay(None).await? {
            return Ok(Operation::replayed(self, id, completed, attempt));
        }
        Err(match attempt.inspect().await?.terminal {
            Terminal::Verified => ExecutionError::ResultUnavailable.into(),
            Terminal::Rejected | Terminal::Cancelled => ExecutionError::Terminal.into(),
            Terminal::Unknown => Error::MissingInput(id),
        })
    }

    /// Continue `id` with its `original` job, which must match its record. It
    /// replays the result, or collects and pays for the exact proposal already
    /// made. It never makes another.
    pub async fn resume_with(&self, id: super::OperationId, original: Job) -> Result<Operation> {
        let open = self.enter_open().await?;
        let held = self.held(id).await?;
        let target = match &held {
            Held::Paid(row) => Target::Paid(self.paid_target(row)?),
            Held::Grant(_, row) => match self.grant_target(row) {
                Ok(target) => Target::Grant(target),
                Err(unavailable) if row.describes(&original) => {
                    let attempt = held.reopen(self).await?;
                    return match self.replay(id, attempt).await {
                        Err(Error::MissingInput(_)) => Err(unavailable),
                        // Only resolved access could show the evidence it asks for.
                        Ok(_) if requires_evidence(&original) => {
                            Err(ExecutionError::InsufficientEvidence.into())
                        }
                        replayed => replayed,
                    };
                }
                Err(_) => return Err(ExecutionError::Identity.into()),
            },
        };
        let mut attempt = self.claim(id, &target, &original, false, false).await?;
        if let Some(attempt) = &mut attempt
            && !attempt.resume_proposal()
        {
            let facts = attempt.inspect().await?;
            return Err(ExecutionError::Unresolved(Box::new(facts)).into());
        }
        let cancel = Arc::new(Cancellation::new());
        let stops = (cancel.clone(), self.stopped_by(&cancel, None));
        self.supervise(
            open,
            id,
            target,
            original,
            attempt,
            Default::default(),
            stops,
        )
    }

    /// The retained channel that `id` was proposed on.
    pub async fn channel(&self, id: super::OperationId) -> Result<ChannelRef> {
        let Held::Paid(row) = self.held(id).await? else {
            return Err(Error::Invalid("a grant has no payment channel".into()));
        };
        let missing = || Error::Unavailable(format!("operation {id} has no retained channel"));
        let (channel, setup) = row.bound_channel().ok_or_else(missing)?;
        self.retained_channels(Some(row.provider()?))
            .await?
            .into_iter()
            .find(|held| (held.channel_id, held.setup_id) == (channel, setup))
            .ok_or_else(missing)
    }

    /// This owner's retained channels on the node's chain, with one provider or
    /// with all. A setup that cannot be reconciled fails the whole list,
    /// since it may still hold funds.
    pub async fn retained_channels(
        &self,
        provider: Option<ProviderAddress>,
    ) -> Result<Vec<ChannelRef>> {
        let (network, owner) = (self.chain().network(), self.principal()?);
        let delegate = self.settlement_signer()?.party_key();
        let held =
            paid_client::retained_wallet_channels(self.chain(), provider, owner, delegate).await?;
        Ok(held
            .into_iter()
            .map(|(provider, held)| ChannelRef {
                chain: self.chain().state_key(),
                network,
                owner,
                provider,
                setup_id: held.setup_id,
                channel_id: held.channel,
                price: held.price,
                assurance: held.assurance,
                trust: Default::default(),
                validators: Vec::new(),
            })
            .collect())
    }

    /// How `channel` finally closed, or `None` while it has not. This reads
    /// the chain and never starts a close.
    pub async fn settlement(
        &self,
        channel: &ChannelRef,
    ) -> Result<Option<FinalizedChannelSettlement>> {
        self.until_shutdown(async {
            let (_gate, options) = self.channel_options(channel).await?;
            let delegate = self.settlement_signer()?.party_key();
            let (setup, owner) = (channel.setup_id, channel.owner);
            let settled =
                paid_client::finalized_channel_settlement(&options, setup, owner, delegate);
            Ok(settled.await?)
        })
        .await
    }

    /// Close `channel` and wait until its payout is final. Work on it must
    /// have drained. An interrupted close continues when settled again.
    pub async fn settle(&self, channel: ChannelRef) -> Result<FinalizedChannelSettlement> {
        let settled = self
            .until_shutdown(async {
                let (_gate, options) = self.channel_options(&channel).await?;
                let signer = self.settlement_signer()?;
                let (setup, owner) = (channel.setup_id, channel.owner);
                Ok(paid_client::settle_channel(&options, setup, owner, signer).await?)
            })
            .await?;
        if (settled.channel, settled.setup_id) != (channel.channel_id, channel.setup_id) {
            return Err(Error::Identity("another channel was settled".into()));
        }
        Ok(settled)
    }

    /// The means to settle `channel`, and the gate that keeps sessions off the
    /// journal a settlement reads.
    async fn channel_options(
        &self,
        channel: &ChannelRef,
    ) -> Result<(tokio::sync::OwnedMutexGuard<()>, PaidWorkOptions)> {
        if channel.chain != self.chain().state_key() || channel.owner != self.principal()? {
            return Err(Error::Identity(
                "the channel belongs to another node".into(),
            ));
        }
        let mut spec = self.paid_spec(channel.provider, channel.price);
        (spec.assurance, spec.apple_policy) = channel.trust.clone();
        let target = self.resolve_paid(spec.with_validators(channel.validators.clone()))?;
        let PaidTargetState::Lazy(lazy) = &target.state else {
            unreachable!("a paid spec resolves lazily");
        };
        let gate = lazy.scoped_gate.clone().lock_owned().await;
        let (_, content) = self.client_resources_within(self.chain(), None).await?;
        Ok((
            gate,
            lazy.spec
                .work_options(lazy.config.clone(), self.context(), content),
        ))
    }

    /// Take the single writer's place on `id`, after checking that its record
    /// and `target` describe `job`.
    async fn claim(
        &self,
        id: super::OperationId,
        target: &Target,
        job: &Job,
        create: bool,
        discard: bool,
    ) -> Result<Option<ExecutionAttempt>> {
        let mut held = match target {
            Target::Local(_) => {
                job.check_local_requirements()
                    .map_err(ExecutionError::from)?;
                return Ok(None);
            }
            Target::Paid(target) => {
                let mut row = self.paid_row(target, job, id)?;
                row.selector = Some(job.digest().to_string());
                Held::Paid(row)
            }
            Target::Grant(target) => {
                let journals = target.options.journal_root.clone();
                Held::Grant(journals, self.grant_row(target, job, id)?)
            }
        };
        if !create {
            return Ok(Some(held.reopen(self).await?));
        }
        let (Held::Paid(row) | Held::Grant(_, row)) = &mut held;
        row.retain = (!discard).into();
        // Reserve IDs under a single lock across this owner's catalogs.
        self.0.home.durability().create_dir_all(&self.0.home)?;
        let _claiming = operations::exclusive(&self.0.home.join("operations")).await?;
        let conflicts = match self.lookup(id).await? {
            Some((known, _)) => {
                known.is_paid() != held.is_paid() || known.row().network != held.row().network
            }
            None => self.bought_elsewhere(id).await?,
        };
        if conflicts {
            return Err(Error::Identity(
                "the ID already names another kind of operation".into(),
            ));
        }
        Ok(Some(held.own(self, true).await?))
    }

    /// Start the one task that owns this submission until it ends. Shutdown
    /// stops it as a caller would, then waits for it.
    #[expect(
        clippy::too_many_arguments,
        reason = "a submission's guard, terms, claim, limits and stops"
    )]
    fn supervise(
        &self,
        open: tokio::sync::OwnedRwLockReadGuard<bool>,
        id: super::OperationId,
        target: Target,
        job: Job,
        mut attempt: Option<ExecutionAttempt>,
        options: RunOptions,
        (cancel, stop): (Arc<Cancellation>, Stop),
    ) -> Result<Operation> {
        let proposed = Arc::new(AtomicBool::new(false));
        let grace = match &target {
            Target::Local(_) => LOCAL_TEARDOWN,
            Target::Grant(grant) => grant.options.control_timeout,
            Target::Paid(_) => Duration::ZERO,
        };
        let (observers, events) = observe(options.observers);
        let (context, producer) = (self.context().child("operation"), self.producer()?.clone());
        let running = proposed.clone();
        let task = tokio::spawn(async move {
            let _open = open;
            let request = WorkRequest::Job(job.input().clone(), job.source_hints().clone());
            let outcome = target
                .invoke(Run {
                    context: &context,
                    request: &request,
                    saved_job: Some(&job),
                    price: Some(job.price()),
                    quote: None,
                    signer: &producer,
                    deadline: options.deadline,
                    stop,
                    proposed: running,
                    observers,
                    deliver: None,
                    attempt: attempt.as_mut().map(tokio::sync::Mutex::new),
                    on_healthy: None,
                    generation: None,
                })
                .await
                .map_err(|error: AttemptError| ExecutionError::from(error).into());
            (outcome, attempt)
        });
        Ok(Operation {
            id,
            node: self.clone(),
            events: Some(events),
            task: Some(task),
            outcome: None,
            attempt: None,
            delivered: false,
            cancel,
            proposed,
            grace,
            deadline: options.deadline,
        })
    }

    /// Retain a paid result for `job` at `target`, as if a provider had made it.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn seed_retained_paid_for_test(
        &self,
        target: &Target,
        job: &Job,
        enrollment: Option<hellas_rpc::ProviderEnrollmentBundle>,
    ) -> Result<super::OperationId> {
        let Target::Paid(paid) = target else {
            return Err(Error::Invalid("a paid target".into()));
        };
        let id = super::OperationId::generate()?;
        let mut attempt = self.claim(id, target, job, true, false).await?;
        let attempt = attempt.as_mut().ok_or(Error::Unknown(id))?;
        let bound = crate::execution::ExecutionTarget {
            network: self.chain().network(),
            provider: paid.provider(),
        };
        let [channel, work] = [b"seeded channel".as_slice(), b"seeded work"].map(Digest::hash);
        let setup = SetupId::from_bytes([9; 32]);
        attempt
            .seed_retained_paid_for_test(bound, channel, setup, work, enrollment)
            .await?;
        Ok(id)
    }

    async fn held(&self, id: super::OperationId) -> Result<Held> {
        let (held, _) = self.lookup(id).await?.ok_or(Error::Unknown(id))?;
        Ok(held)
    }

    /// This owner's record of `id`, read without writing. A purchase must also
    /// be on this chain's network; a grant names its own.
    async fn lookup(&self, id: super::OperationId) -> Result<Option<(Held, Option<Completion>)>> {
        let _open = self.enter_open().await?;
        let (home, client) = (&self.0.home, self.chain().client());
        let grants = crate::identity::grant_data_path(home);
        if !client.as_path().try_exists()? && !grants.try_exists()? {
            return Ok(None);
        }
        let owner = self.existing_principal()?;
        let find = async |directory: &StoreLocation| {
            operations::find(self.context(), directory, owner.as_bytes(), id).await
        };
        let network = self.chain().network();
        let paid = find(&client).await?;
        let mut found: Vec<_> = paid
            .into_iter()
            .filter(|(row, _)| row.network == network.as_str())
            .map(|(row, completion)| (Held::Paid(row), completion))
            .collect();
        if grants.try_exists()? {
            let channels = self.grant_journals(&owner)?;
            let granted = find(&channels).await?;
            found.extend(
                granted
                    .into_iter()
                    .map(|(row, completion)| (Held::Grant(channels.clone(), row), completion)),
            );
        }
        let found = match (found.pop(), found.is_empty()) {
            (found, true) => found,
            _ => return Err(PurchaseError::Identity.into()),
        };
        if let Some((Held::Grant(..), _)) = &found
            && self.bought_elsewhere(id).await?
        {
            return Err(PurchaseError::Identity.into());
        }
        Ok(found)
    }

    /// Whether `id` names a purchase under another chain profile of this home.
    /// Grants are home-wide, but each profile keeps its own purchases.
    async fn bought_elsewhere(&self, id: super::OperationId) -> Result<bool> {
        let (chains, own) = (self.0.home.child("chains"), self.chain().client());
        let entries = match std::fs::read_dir(&chains) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            entries => entries?,
        };
        let owner = self.existing_principal()?;
        for entry in entries {
            let client = chains.child(entry?.file_name()).child("client");
            if client.as_path() == own.as_path() {
                continue;
            }
            let found = operations::find(self.context(), &client, owner.as_bytes(), id);
            if !found.await?.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The target that last served this purchase's provider, for its routes and
    /// trust, or the provider's address alone.
    fn paid_target(&self, row: &Row) -> Result<PaidTarget> {
        let provider = row.provider()?;
        match self.known_target(Route::Paid(provider, self.chain().state_key()))? {
            Some(Target::Paid(target)) => Ok(target),
            _ => self.resolve_paid(self.paid_spec(provider, row.paid_price()?)),
        }
    }

    fn grant_target(&self, row: &Row) -> Result<GrantTarget> {
        let provider = row.provider()?;
        if provider.to_string() != row.provider {
            return Err(PurchaseError::Identity.into());
        }
        let route = Route::Grant(
            provider,
            NetworkId::new(&row.network).ok_or(PurchaseError::Identity)?,
            GrantId(fixed(row.grant_id.as_ref())?),
            ResourceId(Digest::from_bytes(fixed(row.resource.as_ref())?)),
        );
        let Some(Target::Grant(mut target)) = self.known_target(route)? else {
            return Err(Error::Unavailable(
                "resolve this grant's access before recovering its work".into(),
            ));
        };
        target.channel = self.grant_channel(&target.options);
        Ok(target)
    }

    fn known_target(&self, route: Route) -> Result<Option<Target>> {
        let known = self.0.resolved.lock().unwrap();
        known
            .get(&route)
            .map(Target::upgrade_from_registry)
            .transpose()
    }

    /// Keep the latest credential, route and trust without retaining a grant session.
    pub(super) fn remember(&self, target: &Target) {
        let route = match target {
            Target::Paid(paid) => Route::Paid(paid.provider(), paid.durable_chain().state_key()),
            Target::Grant(grant) => Route::Grant(
                grant.provider(),
                grant.offer().network,
                grant.offer().grant.id,
                grant.policy.resource,
            ),
            Target::Local(_) => return,
        };
        let mut target = target.clone().downgrade_for_registry();
        if let Target::Grant(grant) = &mut target {
            grant.channel = Default::default();
        }
        self.0.resolved.lock().unwrap().insert(route, target);
    }

    fn paid_spec(&self, provider: ProviderAddress, price: u64) -> PaidTargetSpec {
        PaidTargetSpec::new(
            self.chain().clone(),
            provider,
            Vec::new(),
            Default::default(),
            Default::default(),
            price,
            Default::default(),
            None,
            None,
        )
    }
}

/// Copy signed output into one bounded queue beside the caller's own observers.
/// A full queue is reported to the reader and never slows the work.
fn observe(
    observers: ExecutionObservers,
) -> (
    ExecutionObservers,
    futures::stream::BoxStream<'static, Result<Event>>,
) {
    let (sender, receiver) = mpsc::channel(OUTPUT_BUFFER_EVENTS);
    let (overflow, overflowed) = watch::channel(false);
    let budget = Arc::new(Semaphore::new(OUTPUT_BUFFER_BYTES));
    let accepted_work = Arc::new(std::sync::OnceLock::new());
    let send = Arc::new(move |event, bytes| emit(&sender, &overflow, &budget, Ok(event), bytes));
    let accepted = {
        let (send, work, caller) = (send.clone(), accepted_work.clone(), observers.accepted);
        Arc::new(
            move |provenance: hellas_rpc::provenance::ExecutionProvenance| {
                let id = *work.get_or_init(|| Digest::from_bytes(provenance.commitment_id));
                if let Some(caller) = &caller {
                    caller(provenance);
                }
                send(Event::Accepted(id), 0);
            },
        )
    };
    let progress = {
        let caller = observers.progress;
        Arc::new(move |envelope: OutputEventEnvelope| {
            if let Some(caller) = &caller {
                caller(envelope.clone())?;
            }
            let bytes = envelope.retained_heap_bytes().unwrap_or(usize::MAX);
            let work = accepted_work.get().copied();
            send(Event::Output(VerifiedPrefix { work, envelope }), bytes);
            Ok(())
        })
    };
    let observers = ExecutionObservers {
        verified: observers.verified,
        progress: Some(progress),
        accepted: Some(accepted),
    };
    let events = response_stream(receiver, overflowed, || Error::Lagged);
    (observers, events)
}

/// `wait` for a caller who gives up at `deadline`. What it waits for continues.
async fn by_deadline<T>(
    node: &Node,
    deadline: Option<SystemTime>,
    wait: impl Future<Output = T>,
) -> Result<T> {
    check_deadline(node.context(), deadline).map_err(ExecutionError::from)?;
    let waited = within(node.context(), deadline, wait).await;
    Ok(waited.map_err(ExecutionError::from)?)
}

/// Whether `job` asks for more of a provider than any signed result shows. A
/// Fetch commits to its own assurance, but neither kind commits to its pins.
fn requires_evidence(job: &Job) -> bool {
    job.require_apple_app_id.is_some()
        || job.require_apple_cdhash.is_some()
        || (matches!(job.input(), crate::job::JobInput::Compute { .. })
            && job.assurance() != Assurance::ProducerSigned)
}
