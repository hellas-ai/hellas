//! Shared paid session acquisition, leasing and recovery across direct and gateway callers.
//!
//! One-shot commands (`Lifetime::Scoped`, `CloseAt::Horizon`) and daemon/gateway
//! pools (`Lifetime::Resident`, `CloseAt::AdmissionCutoff`) both acquire a
//! [`PaidLease`] through [`PaidTarget::acquire`]. The lease holds active user
//! capacity, a generation handle and the channel's per-job read lease, and never
//! holds a mutex guard across stream collection.
use super::invoke::Run;
use super::{PaidTarget, PaidTargetState};
use crate::execution::{
    AttemptError, Completed, ExecutionError, ExecutionTerms, RequestStopped, Stop, Terminal,
    before_proposal, check_deadline, committed, pre, run_paid_shared, unless_stopped, within,
};
use crate::gateway_work::WorkRequest;
use crate::job::Job;
use crate::paid_client::{
    ObservedChannel, OpenFunding, OpenIntent, PaidChannelAdmission, PaidQuote, PaidWorkOptions,
    PaidWorkSession, ProviderChannels, combined_trust, required_assurance,
};
use crate::transact::PurchaseTarget;
use hellas_channel::model::bundle::SetupId;
use hellas_channel::model::setup::WorkChannelDescriptor;
use hellas_rpc::protocol::invocation::InvocationPolicy;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::SystemTime;
use tokio::sync::{Mutex, OwnedMutexGuard};

/// One published resident paid session generation. Binding generation, setup ID,
/// session handle, descriptor and per-generation user count together ensures a
/// settled generation can never block or mislabel its successor.
pub(crate) struct PublishedPaidSession {
    pub(crate) generation: u64,
    pub(crate) setup_id: SetupId,
    pub(crate) session: Arc<Mutex<Option<PaidWorkSession>>>,
    pub(crate) users: Arc<AtomicUsize>,
    pub(crate) observer: Option<Arc<ObservedChannel>>,
    pub(crate) descriptor: WorkChannelDescriptor,
}

impl PublishedPaidSession {
    pub(crate) fn new(generation: u64, session: PaidWorkSession) -> Arc<Self> {
        let setup_id = session.setup_id();
        let observer = session.managed_channel();
        let descriptor = session.descriptor().clone();
        Arc::new(Self {
            generation,
            setup_id,
            session: Arc::new(Mutex::new(Some(session))),
            users: Arc::new(AtomicUsize::new(0)),
            observer,
            descriptor,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotAdmission {
    Admitting,
    /// Superseded by a newer generation or already settled; safe to detach while old leases drain.
    Settled,
    /// Same unsettled generation requested reopen; must wait until active users leave.
    Reopen,
}

/// Activated state of a resident paid target, shared by its clones: the
/// observer, the published session slot and the owner it funds through.
#[derive(Clone)]
pub(crate) struct ResidentPaid {
    pub(crate) channels: Arc<ProviderChannels>,
    pub(crate) failure_generation: Arc<std::sync::atomic::AtomicU64>,
    pub(crate) standalone: bool,
    /// Absent until quoted; saved jobs already carry their policy.
    pub(crate) policy: Option<InvocationPolicy>,
    pub(crate) options: PaidWorkOptions,
    pub(crate) endpoint: iroh::Endpoint,
    pub(crate) settlement_key: hellas_kernel::Secp256k1Signer,
    pub(super) funding: crate::paid_client::SessionFundingOptions,
    owner_principal: hellas_auth::authority::PrincipalId,
    owner: Arc<std::sync::Mutex<Option<Arc<crate::client_owner::ClientOwner>>>>,
    pub(crate) slot: Arc<Mutex<Option<Arc<PublishedPaidSession>>>>,
    pub(crate) opener: Arc<Mutex<()>>,
    pub(crate) active: Arc<AtomicUsize>,
    /// A failure asked for a new session on the next request. A closing channel keeps its session.
    pub(crate) reopen: Arc<std::sync::Mutex<Option<u64>>>,
}
impl ResidentPaid {
    /// Without `channels` the target observes its own provider and stops the
    /// observer when its gateway drains.
    pub(crate) fn new(
        channels: Option<Arc<ProviderChannels>>,
        policy: Option<InvocationPolicy>,
        options: PaidWorkOptions,
        endpoint: iroh::Endpoint,
        settlement_key: hellas_kernel::Secp256k1Signer,
        owner: Arc<crate::client_owner::ClientOwner>,
        funding: crate::paid_client::SessionFundingOptions,
    ) -> Self {
        Self {
            standalone: channels.is_none(),
            channels: channels.unwrap_or_else(ProviderChannels::standalone),
            failure_generation: Default::default(),
            policy,
            options,
            endpoint,
            settlement_key,
            funding,
            owner_principal: owner.principal(),
            owner: Arc::new(std::sync::Mutex::new(Some(owner))),
            slot: Default::default(),
            opener: Default::default(),
            active: Default::default(),
            reopen: Default::default(),
        }
    }

    pub(crate) fn principal(&self) -> hellas_auth::authority::PrincipalId {
        self.owner_principal
    }

    pub(crate) fn require_owner(
        &self,
    ) -> Result<Arc<crate::client_owner::ClientOwner>, ExecutionError> {
        self.owner
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| ExecutionError::Local("paid backend owner has been released".into()))
    }

    pub(crate) fn release_owner(&self) {
        self.owner.lock().unwrap().take();
    }

    pub(crate) async fn slot_admission(
        &self,
        published: &PublishedPaidSession,
    ) -> Result<SlotAdmission, ExecutionError> {
        use crate::paid_client::PaidClientError;
        if published.generation != self.channels.generation() {
            return Ok(SlotAdmission::Settled);
        }
        let reopen = *self.reopen.lock().unwrap() == Some(published.generation);
        let guard = published.session.lock().await;
        let Some(session) = guard.as_ref() else {
            return Ok(SlotAdmission::Settled);
        };
        match session.admission().await {
            Ok(PaidChannelAdmission::AwaitingSettlement) => {
                Err(PaidClientError::AwaitingSettlement(session.descriptor().channel().id()).into())
            }
            Ok(PaidChannelAdmission::Settled) => Ok(SlotAdmission::Settled),
            Ok(PaidChannelAdmission::Open) if !reopen && session.matches_trust(&self.options) => {
                Ok(SlotAdmission::Admitting)
            }
            Err(error) if !reopen => Err(error.into()),
            _ => Ok(SlotAdmission::Reopen),
        }
    }

    pub(crate) async fn quote(
        &self,
        deadline: Option<SystemTime>,
    ) -> Result<PaidQuote, crate::paid_client::PaidClientError> {
        self.require_owner()
            .map_err(|_| crate::paid_client::PaidClientError::MissingState("paid backend owner"))?
            .request_quote(
                &self.options,
                &self.endpoint,
                &self.settlement_key,
                deadline,
            )
            .await
    }

    #[cfg(test)]
    pub(crate) async fn install_session_for_test(
        &self,
        session: PaidWorkSession,
        generation: u64,
    ) -> Arc<PublishedPaidSession> {
        let published = PublishedPaidSession::new(generation, session);
        *self.slot.lock().await = Some(published.clone());
        published
    }

    #[cfg(test)]
    pub(crate) async fn published_slot(&self) -> Option<Arc<PublishedPaidSession>> {
        self.slot.lock().await.clone()
    }
}

/// One-shot sessions own the provider gate through shutdown. Resident leases
/// count against the published generation, even if its slot is replaced.
enum Lifetime {
    Scoped {
        gate: Option<OwnedMutexGuard<()>>,
        runtime: Option<tokio::runtime::Handle>,
    },
    Resident {
        channels: Arc<ProviderChannels>,
        generation: u64,
        users: Arc<AtomicUsize>,
    },
}

/// Displayed quote bound to its target instance, channel generation and
/// original price constraints until submission.
#[derive(Clone)]
pub(crate) struct DisplayedQuote {
    pub(crate) backend: String,
    pub(crate) instance: u64,
    pub(crate) generation: u64,
    pub(crate) price: u64,
    pub(crate) max_price: u64,
    pub(crate) quote: Option<PaidQuote>,
}

/// Borrow only the parts of Run needed for opening. Delivery stays with the
/// caller and the displayed quote is cloned only if used to fund a session.
struct Open<'a, 'r> {
    context: &'a commonware_runtime::tokio::Context,
    request: &'a WorkRequest,
    quote: Option<&'a DisplayedQuote>,
    price: Option<u64>,
    deadline: Option<SystemTime>,
    stop: &'a Stop,
    attempt: Option<&'a Mutex<&'r mut crate::execution::ExecutionAttempt>>,
}

impl Open<'_, '_> {
    fn wait<T>(
        &self,
        operation: impl Future<Output = T>,
    ) -> impl Future<Output = Result<T, RequestStopped>> {
        before_proposal(self.context, self.deadline, self.stop, None, operation)
    }

    fn job(
        &self,
        policy: &InvocationPolicy,
        price: u64,
        assurance: hellas_rpc::Assurance,
    ) -> crate::execution::Result<Job> {
        let input = self.request.admitted(policy, assurance, true)?;
        Ok(Job::from_input(self.price.unwrap_or(price), input)?
            .with_source_hints(self.request.source_hints()))
    }

    fn quoted_job(
        &self,
        quote: PaidQuote,
        assurance: hellas_rpc::Assurance,
    ) -> crate::execution::Result<(Job, Option<PaidQuote>)> {
        let policy = &quote.policy;
        let job = self.job(&policy.invocation_policy, policy.fixed_price, assurance)?;
        Ok((job, Some(quote)))
    }

    fn check_price(&self, price: u64) -> Result<(), AttemptError> {
        if self.quote.is_some_and(|quote| quote.price != price) {
            return Err(pre(ExecutionError::Identity));
        }
        Ok(())
    }

    /// The caller increments resident users under the slot lock, then drops
    /// the lock before this wait. Cancellation drops the same lease as success.
    async fn lease(
        &self,
        lifetime: Lifetime,
        session: Arc<Mutex<Option<PaidWorkSession>>>,
        channel: Option<&Arc<ObservedChannel>>,
        setup_id: SetupId,
        price: u64,
        opened: bool,
    ) -> Result<PaidLease, AttemptError> {
        let mut lease = PaidLease {
            lifetime,
            session,
            exchanges: channel.map(|c| Arc::clone(&c.exchanges)),
            job_lease: None,
            setup_id,
            price: self.price.unwrap_or(price),
            opened,
            committed: false,
        };
        if let Some(channel) = channel {
            lease.job_lease = Some(self.wait(channel.acquire_job_lease()).await?);
        }
        Ok(lease)
    }

    async fn resident(
        &self,
        paid: &ResidentPaid,
        published: Arc<PublishedPaidSession>,
        opened: bool,
    ) -> Result<PaidLease, AttemptError> {
        self.lease(
            Lifetime::Resident {
                channels: paid.channels.clone(),
                generation: published.generation,
                users: published.users.clone(),
            },
            published.session.clone(),
            published.observer.as_ref(),
            published.setup_id,
            published.descriptor.fixed_price(),
            opened,
        )
        .await
    }
}

/// The read lease excludes recovery across stream I/O without holding a mutex.
pub(crate) struct PaidLease {
    lifetime: Lifetime,
    session: Arc<Mutex<Option<PaidWorkSession>>>,
    exchanges: Option<Arc<Mutex<()>>>,
    job_lease: Option<tokio::sync::OwnedRwLockReadGuard<()>>,
    setup_id: SetupId,
    price: u64,
    opened: bool,
    /// Acquiring this lease may have funded a channel, which rules out fallback.
    pub(super) committed: bool,
}

impl PaidLease {
    pub(crate) fn generation(&self) -> u64 {
        match self.lifetime {
            Lifetime::Resident { generation, .. } => generation,
            Lifetime::Scoped { .. } => 0,
        }
    }

    pub(crate) fn setup_id(&self) -> SetupId {
        self.setup_id
    }

    pub(crate) fn is_current_generation(&self) -> bool {
        match &self.lifetime {
            Lifetime::Resident {
                channels,
                generation,
                ..
            } => channels.generation() == *generation,
            Lifetime::Scoped { .. } => true,
        }
    }

    pub(crate) async fn release(mut self) {
        self.job_lease = None;
        if self.is_current_generation()
            && let Lifetime::Scoped { gate, .. } = &mut self.lifetime
        {
            let mut guard = self.session.lock().await;
            if guard
                .as_ref()
                .is_some_and(|session| session.setup_id() == self.setup_id)
                && let Some(mut session) = guard.take()
            {
                session.shutdown().await;
            }
            gate.take();
        }
    }
}

impl Drop for PaidLease {
    fn drop(&mut self) {
        self.job_lease = None;
        match &mut self.lifetime {
            Lifetime::Resident { users, .. } => {
                users.fetch_sub(1, Ordering::AcqRel);
            }
            Lifetime::Scoped { gate, runtime } => {
                if let Some(gate) = gate.take()
                    && let Some(handle) = runtime
                        .take()
                        .or_else(|| tokio::runtime::Handle::try_current().ok())
                {
                    let session = self.session.clone();
                    handle.spawn(async move {
                        let _gate = gate;
                        if let Some(mut session) = session.lock().await.take() {
                            session.shutdown().await;
                        }
                    });
                }
            }
        }
    }
}

/// A refusal after `progress` may no longer fall back to another provider.
fn classify(progress: &AtomicBool, error: AttemptError) -> AttemptError {
    match error {
        AttemptError::PreProposal(error) if progress.load(Ordering::Acquire) => {
            AttemptError::Committed(error)
        }
        error => error,
    }
}

/// Open the channel for `job`. A tracked purchase binds its provider before it
/// funds one, and once bound it reopens only the channel it retained.
pub(crate) async fn open_scoped<'a>(
    (options, endpoint, settlement, owner): super::PaidSessionParts,
    (job, quote): (Job, Option<PaidQuote>),
    attempt: Option<&'a Mutex<&mut crate::execution::ExecutionAttempt>>,
    funding: crate::paid_client::SessionFundingOptions,
    deadline: Option<SystemTime>,
    progress: &'a AtomicBool,
) -> std::result::Result<PaidWorkSession, ExecutionError> {
    let mut mode = OpenFunding::Fresh;
    let mut before_open: Option<crate::client_owner::FundingBinding<'a>> = None;
    if let Some(attempt) = attempt {
        let target = PurchaseTarget {
            network: options.config.network().as_str().into(),
            provider: options.provider,
        };
        let tracked = attempt.lock().await;
        if tracked.inspect().await?.terminal == Terminal::Rejected {
            return Err(ExecutionError::Terminal);
        }
        mode = tracked.prepare_paid_open(
            &job,
            options.expected_price,
            &options.config.chain,
            owner.principal(),
            options.provider,
        )?;
        before_open = Some(Box::new(move |id| {
            Box::pin(async move {
                progress.store(true, Ordering::Release);
                let mut tracked = attempt.lock().await;
                tracked.bind_paid_target_for_funding(target, id).await
            })
        }));
    }
    let intent = OpenIntent {
        job: (mode != OpenFunding::Retained).then(|| Box::new(job)),
        funding: mode,
        quote,
        channels: None,
        before_open,
        signing: Some(progress),
    };
    let opened = PaidWorkSession::open_inner(
        options, endpoint, settlement, owner, intent, funding, deadline,
    );
    let mut session = opened.await?;
    if let Some(attempt) = attempt {
        let channel = session.descriptor().channel().id();
        let mut tracked = attempt.lock().await;
        let bound = tracked.ensure_paid_channel(channel, session.setup_id());
        if let Err(error) = bound {
            session.shutdown().await;
            return Err(error);
        }
    }
    Ok(session)
}

impl PaidTarget {
    /// The activated state a daemon or gateway keeps for this target.
    pub(crate) fn resident(&self) -> Option<&ResidentPaid> {
        match &self.state {
            PaidTargetState::Resident(paid) => Some(paid),
            PaidTargetState::Lazy(_) => None,
        }
    }

    pub(crate) fn current_generation(&self) -> u64 {
        self.resident().map_or(0, |paid| paid.channels.generation())
    }

    /// Acquire a paid lease for one invocation. Validates displayed quote
    /// bindings, opens or reuses a paid channel using `paid_client/observers.rs`,
    /// runs resident recovery under the channel's recovery write barrier, drops
    /// the session mutex before acquiring the per-job read lease, and returns a
    /// `PaidLease` holding capacity and a generation handle.
    pub(crate) fn acquire<'a, 'b, 'r>(
        &'a self,
        run: &'b Run<'r>,
    ) -> impl std::future::Future<Output = std::result::Result<PaidLease, AttemptError>>
    + Send
    + use<'a, 'b, 'r> {
        let open = Open {
            context: run.context,
            request: run.request,
            quote: run.quote.as_ref(),
            price: run.price.or_else(|| run.quote.as_ref().map(|q| q.price)),
            deadline: run.deadline,
            stop: &run.stop,
            attempt: run.attempt.as_ref(),
        };
        let saved_job = run.saved_job;
        async move {
            if let Some(displayed) = open.quote
                && (displayed.instance != self.instance
                    || displayed.price > displayed.max_price
                    || displayed.price > self.max_price())
            {
                return Err(pre(ExecutionError::Identity));
            }
            // Whether this request may have committed funds or an attempt.
            // Fallback is safe only while it stays false.
            let progress = AtomicBool::new(match open.attempt {
                Some(attempt) => attempt.lock().await.is_paid_bound(),
                None => false,
            });
            let trust = match self.required_trust(saved_job) {
                Ok(trust) => trust,
                Err(error) => return Err(classify(&progress, pre(error))),
            };
            // Opening a session is deep, so keep it off the caller's stack.
            match &self.state {
                PaidTargetState::Lazy(lazy) => {
                    Box::pin(self.acquire_scoped(lazy, open, trust, &progress)).await
                }
                PaidTargetState::Resident(paid) => {
                    // Resident leases serve untracked gateway requests only.
                    if open.attempt.is_some() || saved_job.is_some() {
                        return Err(classify(&progress, pre(ExecutionError::Identity)));
                    }
                    Box::pin(self.acquire_resident(paid, open, &progress)).await
                }
            }
            .map(|mut lease| {
                lease.committed = progress.load(Ordering::Acquire);
                lease
            })
            .map_err(|error| classify(&progress, error))
        }
    }

    async fn acquire_scoped(
        &self,
        lazy: &super::LazyPaidTarget,
        open: Open<'_, '_>,
        (assurance, apple_policy): (hellas_rpc::Assurance, hellas_client::ApplePolicy),
        progress: &AtomicBool,
    ) -> Result<PaidLease, AttemptError> {
        let deadline = open.deadline;
        check_deadline(open.context, deadline)?;
        let node = lazy.node().map_err(|error| pre(error.into_execution()))?;
        let stop = combine_stop(open.stop.clone(), node.shutdown_stop());
        let open = Open {
            stop: &stop,
            ..open
        };
        let _lifecycle = open
            .wait(node.enter_open())
            .await?
            .map_err(|error| pre(error.into_execution()))?;
        let gate = open.wait(lazy.scoped_gate.clone().lock_owned()).await?;
        let (mut options, endpoint, settlement_key, owner) = unless_stopped(
            open.stop,
            None,
            Box::pin(self.session_parts_within(deadline)),
        )
        .await?
        .map_err(|error| pre(error.into_execution()))?;
        options.assurance = assurance;
        options.apple_policy = apple_policy;
        let (job, open_quote) = match (open.request, open.attempt) {
            (WorkRequest::Job(input, hints), _) => {
                let price = open.price.unwrap_or(options.expected_price);
                let job = Job::from_input(price, input.clone())
                    .map_err(pre)?
                    .with_source_hints(hints.clone());
                let quote = open.quote.filter(|_| open.attempt.is_none());
                (job, quote.and_then(|q| q.quote.clone()))
            }
            (WorkRequest::Fetch(_), Some(_)) => return Err(pre(ExecutionError::Identity)),
            (WorkRequest::Fetch(_), None) => {
                if let Some(policy) = self.policy() {
                    (
                        open.job(policy, options.expected_price, assurance)
                            .map_err(pre)?,
                        None,
                    )
                } else {
                    let quote = match open.quote.and_then(|q| q.quote.clone()) {
                        Some(quote) => quote,
                        None => unless_stopped(
                            open.stop,
                            None,
                            owner.request_quote(&options, &endpoint, &settlement_key, deadline),
                        )
                        .await?
                        .map_err(pre)?,
                    };
                    open.quoted_job(quote, assurance).map_err(pre)?
                }
            }
        };
        let mut session = unless_stopped(
            open.stop,
            None,
            Box::pin(open_scoped(
                (options, endpoint, settlement_key, owner),
                (job, open_quote),
                open.attempt,
                self.funding(),
                deadline,
                progress,
            )),
        )
        .await?
        .map_err(pre)?;
        let setup_id = session.setup_id();
        let channel = session.managed_channel();
        let session_price = session.descriptor().fixed_price();
        if let Err(error) = open.check_price(session_price) {
            session.shutdown().await;
            return Err(error);
        }
        open.lease(
            Lifetime::Scoped {
                gate: Some(gate),
                runtime: tokio::runtime::Handle::try_current().ok(),
            },
            Arc::new(Mutex::new(Some(session))),
            channel.as_ref(),
            setup_id,
            session_price,
            true,
        )
        .await
    }

    async fn acquire_resident(
        &self,
        paid: &ResidentPaid,
        open: Open<'_, '_>,
        progress: &AtomicBool,
    ) -> Result<PaidLease, AttemptError> {
        let deadline = open.deadline;
        check_deadline(open.context, deadline)?;
        // The channel observer's refusal, including a stopped observer, comes first.
        paid.channels.admitting().map_err(pre)?;
        if let Some(lease) = self.try_lease_published(paid, &open).await? {
            return Ok(lease);
        }

        // Elect one opener and run retained recovery outside the slot mutex.
        let opening = open.wait(paid.opener.lock()).await?;
        if let Some(lease) = self.try_lease_published(paid, &open).await? {
            return Ok(lease);
        }

        let owner = paid.require_owner().map_err(pre)?;
        let open_generation = paid.channels.generation();
        let observed = paid.channels.admitting().map_err(pre)?;
        let mut session = open
            .wait(Box::pin(async {
                let assurance = paid.options.assurance;
                let (job, funding_quote) = if let Some(channel) = &observed {
                    let descriptor = &channel.descriptor;
                    (
                        open.job(
                            descriptor.invocation_policy(),
                            descriptor.fixed_price(),
                            assurance,
                        )?,
                        None,
                    )
                } else if let Some(policy) = &paid.policy {
                    (
                        open.job(policy, paid.options.expected_price, assurance)?,
                        None,
                    )
                } else {
                    let quote = match open
                        .quote
                        .filter(|q| q.generation == open_generation)
                        .and_then(|q| q.quote.clone())
                    {
                        Some(quote) => quote,
                        None => paid.quote(deadline).await?,
                    };
                    open.quoted_job(quote, assurance)?
                };
                let session = PaidWorkSession::open_inner(
                    paid.options.clone(),
                    paid.endpoint.clone(),
                    paid.settlement_key.clone(),
                    owner,
                    OpenIntent {
                        job: Some(Box::new(job)),
                        funding: OpenFunding::Fresh,
                        quote: funding_quote,
                        before_open: None,
                        channels: Some(&paid.channels),
                        signing: Some(progress),
                    },
                    self.funding(),
                    deadline,
                )
                .await?;
                Ok::<_, ExecutionError>(session)
            }))
            .await?
            .map_err(pre)?;

        let channel = session
            .managed_channel()
            .expect("resident target opened an observed channel");
        let recovery = Open {
            deadline: Some(
                paid.options
                    .deadline(deadline, crate::paid_client::OPEN_TIMEOUT),
            ),
            ..open
        };
        tokio::select! {
            refusal = channel.stopped() => return Err(pre(refusal)),
            result = async {
                let _recovering = recovery.wait(channel.jobs.write()).await?;
                recovery.wait(session.recover_retained()).await?.map_err(pre)
            } => result?,
        }

        // Verify the channel is still open on the same generation before publishing.
        let admission = open.wait(session.admission()).await?.map_err(pre)?;
        if admission != PaidChannelAdmission::Open || paid.channels.generation() != open_generation
        {
            return Err(pre(ExecutionError::RecoveryRequired));
        }

        let published = PublishedPaidSession::new(open_generation, session);
        {
            let mut slot = open.wait(paid.slot.lock()).await?;
            if paid.channels.generation() != open_generation {
                return Err(pre(ExecutionError::RecoveryRequired));
            }
            *slot = Some(published.clone());
            *paid.reopen.lock().unwrap() = None;
            open.check_price(published.descriptor.fixed_price())?;
            published.users.fetch_add(1, Ordering::AcqRel);
        }
        drop(opening);
        open.resident(paid, published, true).await
    }

    async fn try_lease_published(
        &self,
        paid: &ResidentPaid,
        open: &Open<'_, '_>,
    ) -> Result<Option<PaidLease>, AttemptError> {
        let published = loop {
            // Snapshot the slot and drop `paid.slot` before awaiting session admission
            // so a paused payment acknowledgement never blocks successor generations.
            let existing = open.wait(paid.slot.lock()).await?.clone();
            let Some(existing) = existing else {
                return Ok(None);
            };
            let admission = if existing.generation != paid.channels.generation() {
                SlotAdmission::Settled
            } else {
                tokio::select! {
                    biased;
                    _ = async {
                        match &existing.observer {
                            Some(obs) => obs.stopped().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        paid.channels.admitting().map_err(pre)?;
                        if existing.generation != paid.channels.generation() {
                            SlotAdmission::Settled
                        } else {
                            return Err(pre(ExecutionError::RecoveryRequired));
                        }
                    }
                    result = open.wait(paid.slot_admission(&existing)) => result?.map_err(pre)?,
                }
            };

            let mut slot = open.wait(paid.slot.lock()).await?;
            if slot.as_ref().is_none_or(|cur| !Arc::ptr_eq(cur, &existing)) {
                continue;
            }
            let effective = if existing.generation != paid.channels.generation() {
                SlotAdmission::Settled
            } else if admission == SlotAdmission::Admitting
                && *paid.reopen.lock().unwrap() == Some(existing.generation)
            {
                SlotAdmission::Reopen
            } else {
                admission
            };
            match effective {
                SlotAdmission::Admitting => {
                    open.check_price(existing.descriptor.fixed_price())?;
                    existing.users.fetch_add(1, Ordering::AcqRel);
                    drop(slot);
                    break existing;
                }
                SlotAdmission::Reopen if existing.users.load(Ordering::Acquire) != 0 => {
                    return Err(pre(ExecutionError::RecoveryRequired));
                }
                SlotAdmission::Settled | SlotAdmission::Reopen => {
                    // Old leases retain their own generation and user count.
                    slot.take();
                    return Ok(None);
                }
            }
        };
        open.resident(paid, published, false).await.map(Some)
    }

    /// The provider trust this target and a saved job require together.
    fn required_trust(
        &self,
        job: Option<&Job>,
    ) -> crate::execution::Result<(hellas_rpc::Assurance, hellas_client::ApplePolicy)> {
        let (assurance, policy) = match &self.state {
            PaidTargetState::Lazy(lazy) => (lazy.spec.assurance, &lazy.spec.apple_policy),
            PaidTargetState::Resident(paid) => (paid.options.assurance, &paid.options.apple_policy),
        };
        let (assurance, policy) = combined_trust(assurance, policy, job)?;
        Ok((required_assurance(assurance, &policy), policy))
    }

    fn check_replay(
        &self,
        job: Option<&Job>,
        completed: &Completed,
        enrollment: Option<&hellas_rpc::ProviderEnrollmentBundle>,
    ) -> crate::execution::Result<()> {
        let (assurance, policy) = self.required_trust(job)?;
        // Results without enrollment establish only the producer signature.
        let Some(enrollment) = enrollment else {
            if assurance != hellas_rpc::Assurance::ProducerSigned {
                return Err(ExecutionError::InsufficientEvidence);
            }
            return Ok(());
        };
        let provider = self.provider();
        let statement = &enrollment.genesis.statement;
        if statement.producer_public_key != completed.provider_key
            || statement.transport_public_key
                != hellas_auth::PublicKey::Ed25519(*provider.node.as_bytes())
        {
            return Err(ExecutionError::Identity);
        }
        provider
            .trust(
                hellas_rpc::Assurance::AppleAppAttest,
                policy,
                crate::identity::assertion_counters(self.durable_chain().home()),
            )
            .verify_enrollment(enrollment)
            .map_err(crate::paid_client::PaidClientError::from)?;
        Ok(())
    }

    /// Verify the reservation against this target before reading retained bytes
    /// or opening an endpoint, content store or funding wallet.
    async fn replay(
        &self,
        slot: &Mutex<&mut crate::execution::ExecutionAttempt>,
        request: &WorkRequest,
        price: Option<u64>,
        job: Option<&Job>,
    ) -> std::result::Result<Option<Completed>, AttemptError> {
        let WorkRequest::Job(input, _) = request else {
            return Err(pre(ExecutionError::Identity));
        };
        let tracked = slot.lock().await;
        let refused = if tracked.is_paid_bound() {
            committed
        } else {
            pre
        };
        let owner = match &self.state {
            PaidTargetState::Lazy(lazy) => lazy.node().and_then(|node| node.existing_principal()),
            PaidTargetState::Resident(paid) => Ok(paid.principal()),
        }
        .map_err(|_| refused(ExecutionError::Identity))?;
        let price = price.unwrap_or_else(|| self.max_price());
        tracked
            .matches(input, ExecutionTerms::Paid { price })
            .map_err(refused)?;
        let named = Job::from_input(price, input.clone()).map_err(|error| refused(error.into()))?;
        tracked
            .prepare_paid_open(
                &named,
                self.max_price(),
                self.durable_chain(),
                owner,
                self.provider(),
            )
            .map_err(refused)?;
        let Some((completed, enrollment)) = tracked.replay(None).await.map_err(committed)? else {
            return Ok(None);
        };
        self.check_replay(job, &completed, enrollment.as_ref())
            .map_err(committed)?;
        Ok(Some(completed))
    }

    /// Unified paid execution for both direct commands and gateway requests.
    /// Records the bound channel generation in `run.generation` so stale
    /// completions cannot close, reopen or rehabilitate a replacement generation.
    pub(crate) async fn invoke(
        &self,
        run: Run<'_>,
    ) -> std::result::Result<Completed, AttemptError> {
        let initial_generation = self.current_generation();
        if let Some(slot) = run.generation {
            slot.store(initial_generation, Ordering::Release);
        }
        if let Some(slot) = &run.attempt
            && let Some(completed) = self
                .replay(slot, run.request, run.price, run.saved_job)
                .await?
        {
            check_deadline(run.context, run.deadline)?;
            return completed.deliver(run.deliver);
        }

        let lease = self.acquire(&run).await?;
        let generation = lease.generation();
        if let Some(slot) = run.generation {
            slot.store(generation, Ordering::Release);
        }
        if lease.opened
            && let Some(on_healthy) = run.on_healthy
        {
            on_healthy(generation);
        }
        self.run_leased(lease, run).await
    }

    pub(super) async fn run_leased(
        &self,
        lease: PaidLease,
        run: Run<'_>,
    ) -> std::result::Result<Completed, AttemptError> {
        let generation = lease.generation();
        let Run {
            context,
            request,
            saved_job,
            signer,
            deadline,
            stop,
            proposed,
            observers,
            deliver,
            attempt,
            on_healthy,
            ..
        } = run;
        let mut attempt = attempt.map(|slot| slot.into_inner());

        let mut outcome = Box::pin(run_paid_shared(
            &lease.session,
            lease.exchanges.as_deref(),
            Some(lease.setup_id()),
            matches!(lease.lifetime, Lifetime::Scoped { .. }),
            request,
            lease.price,
            signer,
            (context, deadline, &stop, observers, &proposed),
            attempt.as_deref_mut(),
        ))
        .await;

        if let Err(AttemptError::Committed(error)) = &outcome
            && matches!(**error, ExecutionError::RecoveryRequired)
            && let Some(tracked) = attempt
        {
            let recovered = async {
                let mut guard = within(context, deadline, lease.session.lock()).await?;
                let session = guard
                    .as_mut()
                    .ok_or_else(|| committed(ExecutionError::Identity))?;
                let facts = within(context, deadline, tracked.recover_paid(session))
                    .await?
                    .map_err(committed)?;
                if facts.result_available
                    && let Some((completed, enrollment)) =
                        tracked.replay(None).await.map_err(committed)?
                {
                    self.check_replay(saved_job, &completed, enrollment.as_ref())
                        .map_err(committed)?;
                    return Ok(completed);
                }
                Err(committed(ExecutionError::Unresolved(Box::new(facts))))
            }
            .await;
            outcome = recovered;
        }

        let delivered = match outcome {
            Ok(completed) => {
                if let Some(on_healthy) = on_healthy {
                    on_healthy(generation);
                }
                check_deadline(context, deadline)
                    .map_err(AttemptError::Stopped)
                    .and_then(|()| completed.deliver(deliver))
            }
            Err(AttemptError::PreProposal(error)) if lease.committed => {
                Err(AttemptError::Committed(error))
            }
            Err(error) => Err(error),
        };

        lease.release().await;
        delivered
    }
}

pub(super) fn combine_stop(first: Stop, second: Stop) -> Stop {
    use futures::FutureExt as _;
    async move {
        tokio::select! {
            () = first => {}
            () = second => {}
        }
    }
    .boxed()
    .shared()
}
