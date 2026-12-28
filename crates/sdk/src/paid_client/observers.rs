//! The daemon keeps the payer journal from the first exported payment signature
//! until certified settlement, even when the provider or its route goes away.
use super::*;
use hellas_channel::model::offer::SignedPaidOffer;
use hellas_channel::work_store::{Channel, SetupEnd};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, Weak};
use tokio::sync::{Semaphore, watch};

// A block can wake every channel at once. The permit covers its certified
// reads and submissions, never the wait for the next block or a provider.
const OBSERVATION_CONCURRENCY: usize = 8;
/// Bounds the single post-mount height read so a silent source yields promptly
/// to fallback selection or retry without stalling unrelated observers.
pub(super) const MOUNT_HEIGHT_CHECK_BOUND: Duration = Duration::from_secs(2);

pub(crate) struct PayerChannels {
    pairs: Mutex<BTreeMap<(PathBuf, iroh::EndpointId), Arc<ProviderChannels>>>,
    chains: Mutex<BTreeMap<PathBuf, watch::Sender<hellas_chain::chain_dir::ChainDir>>>,
    reads: Arc<Semaphore>,
    #[cfg(test)]
    permits_acquired: Arc<std::sync::atomic::AtomicUsize>,
}

impl Default for PayerChannels {
    fn default() -> Self {
        Self {
            pairs: Default::default(),
            chains: Default::default(),
            reads: Arc::new(Semaphore::new(OBSERVATION_CONCURRENCY)),
            #[cfg(test)]
            permits_acquired: Default::default(),
        }
    }
}

impl PayerChannels {
    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.reads.available_permits()
    }

    #[cfg(test)]
    pub(crate) fn permits_acquired(&self) -> usize {
        self.permits_acquired.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) async fn acquire_permits_for_test(
        &self,
        n: u32,
    ) -> tokio::sync::OwnedSemaphorePermit {
        self.reads.clone().acquire_many_owned(n).await.unwrap()
    }
    fn route_watch(
        &self,
        chain: &hellas_chain::chain_dir::ChainDir,
    ) -> watch::Receiver<hellas_chain::chain_dir::ChainDir> {
        let mut chains = self.chains.lock().unwrap();
        chains
            .entry(chain.as_path().to_owned())
            .or_insert_with(|| watch::channel(chain.clone()).0)
            .subscribe()
    }

    /// Publish updated durable validator routes for `chain` to all retained
    /// and active observers sharing this chain directory.
    pub(crate) fn update_chain(&self, chain: &hellas_chain::chain_dir::ChainDir) {
        let mut chains = self.chains.lock().unwrap();
        match chains.entry(chain.as_path().to_owned()) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                entry.get().send_if_modified(|current| {
                    if current.validators() != chain.validators() {
                        *current = chain.clone();
                        true
                    } else {
                        false
                    }
                });
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(watch::channel(chain.clone()).0);
            }
        }
    }

    pub(crate) fn provider(
        &self,
        config: &WorkConfig,
        node: iroh::EndpointId,
    ) -> Arc<ProviderChannels> {
        let routes = self.route_watch(&config.chain);
        let mut pairs = self.pairs.lock().unwrap();
        pairs
            .entry((config.chain.as_path().to_owned(), node))
            .or_insert_with(|| {
                Arc::new(ProviderChannels::new(
                    self.reads.clone(),
                    Some(routes),
                    #[cfg(test)]
                    self.permits_acquired.clone(),
                ))
            })
            .clone()
    }

    pub(crate) async fn restore(
        &self,
        context: &commonware_runtime::tokio::Context,
        books: Vec<RecoveredBook>,
        config: &WorkConfig,
        content: &hellas_store::content::DiskStore,
        owner: hellas_auth::authority::PrincipalId,
        signer: &Secp256k1Signer,
    ) -> Result<()> {
        let chain = &config.chain;
        let mut duties = BTreeMap::new();
        let mut waiting = Vec::new();
        for duty in crate::client_owner::duties(chain, owner, signer.party_key(), None).await? {
            if duties.insert(duty.setup, duty).is_some() {
                return Err(PaidClientError::AmbiguousRecovery);
            }
        }
        for RecoveredBook {
            setup: mut store,
            journal,
        } in books
        {
            let state = store.state();
            let duty = duties
                .remove(&state.setup_id())
                .ok_or(PaidClientError::MissingState("wallet setup duty"))?;
            let signed = funding::duty_offer(&duty, state)?.clone();
            let address = duty.provider;
            if chain.client_journals(&address.to_string()).as_path() != store.root().as_path()
                || duty.channel.is_some_and(|id| {
                    journal
                        .as_ref()
                        .is_none_or(|book| book.state().channel().id() != id)
                })
            {
                return Err(PaidClientError::InputMismatch("wallet setup duty"));
            }
            check_client_party(&signed.offer().proposal, owner, signer.party_key())?;
            if duty.pending.is_some() || duty.expired.is_some() {
                continue;
            }
            let Some(descriptor) = state.close_descriptor().cloned() else {
                continue;
            };
            if matches!(
                state.end(),
                Some(SetupEnd::Aborted(_) | SetupEnd::Faulted(_))
            ) {
                continue;
            }
            let journal = if state.origin().is_some() {
                let journal =
                    funding::recover_channel(store.root(), &duty, state, content, journal).await?;
                if duty.channel.is_none() {
                    funding::mounted(chain, state).await?;
                }
                if journal.state().is_settled() {
                    let floor = journal.state().cursor().0;
                    if journal.state().settlement().is_some() && duty.closed != Some(floor) {
                        funding::Binding::new(&signed)?.close(chain, floor).await?;
                    }
                    self.provider(config, address.node)
                        .floor
                        .fetch_max(floor, Ordering::Release);
                    continue;
                }
                Some(journal)
            } else {
                None
            };
            let initial = if let Some(journal) = journal {
                let admission = PaidChannelAdmission::of(journal.state());
                ChannelState::Funded(
                    ClientService::new(
                        context.child("paid_channel"),
                        PaidEndpoint::recover(journal, signer.clone())?,
                    ),
                    admission,
                    false,
                )
            } else {
                store.set_content_store(content.clone());
                let setup = SetupEndpoint::new(
                    store,
                    signer.clone(),
                    PaymentAdmission::Proposes(Box::new(signed.offer().policy.clone())),
                );
                ChannelState::Armed(SetupService::new(setup))
            };
            waiting.push((address.node, initial, descriptor, signed));
        }
        if duties.values().any(|d| d.pending.is_none()) {
            return Err(PaidClientError::MissingState("wallet setup book"));
        }
        // Only permit collection and validator observations after reconciling
        // every root, including providers with no configured route.
        content
            .finish_recovery()
            .await
            .map_err(hellas_channel::work_store::WorkStoreError::from)?;
        for (node, initial, descriptor, signed) in waiting {
            self.provider(config, node)
                .start(context, initial, descriptor, signed, config, signer, None);
        }
        Ok(())
    }

    pub(crate) async fn shutdown(&self) {
        let pairs = std::mem::take(&mut *self.pairs.lock().unwrap());
        for pair in pairs.into_values() {
            pair.shutdown().await;
        }
    }
}

impl PaidChannelAdmission {
    pub(super) fn of(state: &Channel) -> Self {
        if state.is_settled() {
            Self::Settled
        } else if state.is_closing() || !state.has_job_window() {
            Self::AwaitingSettlement
        } else {
            Self::Open
        }
    }
}

#[derive(Clone)]
pub(crate) enum ChannelState {
    Armed(SetupService),
    Funded(ClientService, PaidChannelAdmission, bool),
    Ended,
    /// The observer stopped on a journal error. The channel may still hold
    /// funds, so it keeps its place and refuses work until the daemon restarts.
    Failed(Arc<str>),
}

pub(crate) struct ObservedChannel {
    pub(crate) exchanges: Arc<tokio::sync::Mutex<()>>,
    pub(crate) jobs: Arc<tokio::sync::RwLock<()>>,
    pub(super) signed: SignedPaidOffer,
    pub(crate) descriptor: WorkChannelDescriptor,
    state: Option<watch::Receiver<ChannelState>>,
    scoped: bool,
    owned_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ObservedChannel {
    /// Whether this observer belongs to a single scoped (`CloseAt::Horizon`)
    /// session rather than a resident [`ProviderChannels`] table.
    pub(crate) fn is_scoped(&self) -> bool {
        self.scoped
    }

    /// Acquire a per-job read lease, blocking recovery write barriers until dropped.
    pub(crate) async fn acquire_job_lease(&self) -> tokio::sync::OwnedRwLockReadGuard<()> {
        Arc::clone(&self.jobs).read_owned().await
    }

    pub(crate) fn abort_scoped(&self) {
        if self.scoped
            && let Some(task) = self.owned_task.lock().unwrap().as_ref()
        {
            task.abort();
        }
    }

    pub(crate) async fn shutdown_scoped(&self) {
        if !self.scoped {
            return;
        }
        let task = self.owned_task.lock().unwrap().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }

    pub(super) fn start_scoped(
        context: &commonware_runtime::tokio::Context,
        client: &ClientService,
        descriptor: WorkChannelDescriptor,
        signed: SignedPaidOffer,
        config: WorkConfig,
        remote: RemoteLightClient,
    ) -> Arc<Self> {
        let task = tokio::spawn(run_observer(
            context.child("paid_observer"),
            ObserverJournal::Channel(client.observer()),
            descriptor.clone(),
            signed.clone(),
            config,
            Some(remote),
            None,
        ));
        Arc::new(Self {
            exchanges: Default::default(),
            jobs: Default::default(),
            signed,
            descriptor,
            state: None,
            scoped: true,
            owned_task: Mutex::new(Some(task)),
        })
    }

    #[cfg(test)]
    pub(crate) fn detached_for_test(
        signed: SignedPaidOffer,
        descriptor: WorkChannelDescriptor,
    ) -> Arc<Self> {
        Arc::new(Self {
            exchanges: Default::default(),
            jobs: Default::default(),
            signed,
            descriptor,
            state: None,
            scoped: false,
            owned_task: Mutex::new(None),
        })
    }

    /// Waits until the observer stops and returns why the channel takes no more work.
    pub(crate) async fn stopped(&self) -> PaidClientError {
        let Some(mut state) = self.state.clone() else {
            return std::future::pending().await;
        };
        let _ = state
            .wait_for(|state| matches!(state, ChannelState::Ended | ChannelState::Failed(_)))
            .await;
        match &*state.borrow() {
            ChannelState::Failed(reason) => self.unobserved(reason),
            _ => PaidClientError::AwaitingSettlement(self.descriptor.channel().id()),
        }
    }

    fn unobserved(&self, reason: &Arc<str>) -> PaidClientError {
        PaidClientError::ChannelUnobserved {
            channel: self.descriptor.channel().id(),
            reason: reason.clone(),
        }
    }

    /// Waits within the caller's own deadline: the open that attaches bounds it.
    pub(super) async fn attach(
        &self,
        context: &commonware_runtime::tokio::Context,
        dialer: &ProviderDialer,
    ) -> Result<ClientService> {
        let Some(mut state) = self.state.clone() else {
            return Err(PaidClientError::NoRetainedChannel);
        };
        let initial = state.borrow_and_update().clone();
        if let ChannelState::Armed(setup) = initial
            && setup.state().await?.revision() == Some(2)
        {
            tokio::select! {
                result = exchange_setup(context, dialer, &setup) => result?,
                changed = state.wait_for(|state| !matches!(state, ChannelState::Armed(_))) => {
                    changed.map_err(|_| PaidClientError::NoRetainedChannel)?;
                }
            }
        }
        loop {
            match state.borrow_and_update().clone() {
                ChannelState::Funded(
                    _,
                    PaidChannelAdmission::AwaitingSettlement | PaidChannelAdmission::Settled,
                    _,
                )
                | ChannelState::Ended => {
                    return Err(PaidClientError::AwaitingSettlement(
                        self.descriptor.channel().id(),
                    ));
                }
                ChannelState::Failed(reason) => return Err(self.unobserved(&reason)),
                ChannelState::Funded(client, PaidChannelAdmission::Open, true) => {
                    return Ok(client);
                }
                ChannelState::Armed(_)
                | ChannelState::Funded(_, PaidChannelAdmission::Open, false) => {}
            }
            state
                .changed()
                .await
                .map_err(|_| PaidClientError::NoRetainedChannel)?;
        }
    }
}

type Active = BTreeMap<SetupId, (Arc<ObservedChannel>, tokio::task::JoinHandle<()>)>;

pub(crate) struct ProviderChannels {
    active: Mutex<Active>,
    floor: std::sync::atomic::AtomicU64,
    routes: Mutex<Vec<Weak<crate::gateway_work::BackendRoute>>>,
    generation: std::sync::atomic::AtomicU64,
    pub(crate) opening: tokio::sync::Mutex<()>,
    reads: Arc<Semaphore>,
    chain_routes: Option<watch::Receiver<hellas_chain::chain_dir::ChainDir>>,
    #[cfg(test)]
    permits_acquired: Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for ProviderChannels {
    fn drop(&mut self) {
        for (_, task) in self.active.get_mut().unwrap().values() {
            task.abort();
        }
    }
}

impl ProviderChannels {
    pub(crate) async fn shutdown(&self) {
        let channels = std::mem::take(&mut *self.active.lock().unwrap());
        for (_, (entry, task)) in channels {
            task.abort();
            let _ = task.await;
            if let Some(state) = entry.state.as_ref().map(|state| state.borrow().clone()) {
                release(state).await;
            }
        }
    }
    pub(crate) fn standalone() -> Arc<Self> {
        Arc::new(Self::new(
            Arc::new(Semaphore::new(OBSERVATION_CONCURRENCY)),
            None,
            #[cfg(test)]
            Default::default(),
        ))
    }

    fn new(
        reads: Arc<Semaphore>,
        chain_routes: Option<watch::Receiver<hellas_chain::chain_dir::ChainDir>>,
        #[cfg(test)] permits_acquired: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        Self {
            active: Default::default(),
            floor: Default::default(),
            routes: Default::default(),
            generation: Default::default(),
            opening: Default::default(),
            reads,
            chain_routes,
            #[cfg(test)]
            permits_acquired,
        }
    }
    pub(crate) fn current(&self) -> Result<Option<Arc<ObservedChannel>>> {
        let active = self.active.lock().unwrap();
        match active.len() {
            0 => Ok(None),
            1 => Ok(active.values().next().map(|(entry, _)| entry.clone())),
            _ => Err(PaidClientError::AmbiguousRecovery),
        }
    }

    pub(super) fn floor(&self) -> u64 {
        self.floor.load(Ordering::Acquire)
    }

    pub(crate) fn register(&self, backend: &Arc<crate::gateway_work::BackendRoute>) {
        let mut routes = self.routes.lock().unwrap();
        routes.retain(|route| route.strong_count() > 0);
        routes.push(Arc::downgrade(backend));
    }

    fn notify_routes(&self) {
        let routes = self
            .routes
            .lock()
            .unwrap()
            .iter()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        for backend in routes {
            backend.channel_changed();
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn admitting(&self) -> Result<Option<Arc<ObservedChannel>>> {
        let Some(entry) = self.current()? else {
            return Ok(None);
        };
        let Some(state) = &entry.state else {
            return Ok(Some(entry));
        };
        let refusal = match &*state.borrow() {
            ChannelState::Funded(_, PaidChannelAdmission::AwaitingSettlement, _) => Some(
                PaidClientError::AwaitingSettlement(entry.descriptor.channel().id()),
            ),
            ChannelState::Failed(reason) => Some(entry.unobserved(reason)),
            _ => None,
        };
        refusal.map_or(Ok(Some(entry)), Err)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the observer takes the channel, its terms and its first source"
    )]
    pub(crate) fn start(
        self: &Arc<Self>,
        context: &commonware_runtime::tokio::Context,
        initial: ChannelState,
        descriptor: WorkChannelDescriptor,
        signed: SignedPaidOffer,
        config: &WorkConfig,
        signer: &Secp256k1Signer,
        remote: Option<RemoteLightClient>,
    ) -> Arc<ObservedChannel> {
        let id = signed.offer().proposal.setup_id();
        let journal = match &initial {
            ChannelState::Armed(setup) => ObserverJournal::Setup(setup.clone()),
            ChannelState::Funded(client, _, _) => ObserverJournal::Channel(client.observer()),
            ChannelState::Ended | ChannelState::Failed(_) => unreachable!(),
        };
        let (state, receiver) = watch::channel(initial);
        let entry = Arc::new(ObservedChannel {
            exchanges: Default::default(),
            jobs: Default::default(),
            signed,
            descriptor: descriptor.clone(),
            state: Some(receiver),
            scoped: false,
            owned_task: Mutex::new(None),
        });
        let daemon = DaemonObserver {
            pair: Arc::downgrade(self),
            id,
            state,
            signer: signer.clone(),
            reads: self.reads.clone(),
            routes: self.chain_routes.clone(),
            #[cfg(test)]
            permits_acquired: self.permits_acquired.clone(),
        };
        let mut config = config.clone();
        if let Some(chain_routes) = &self.chain_routes {
            config.chain = chain_routes.borrow().clone();
        }
        let mut active = self.active.lock().unwrap();
        let task = tokio::spawn(run_observer(
            context.child("paid_observer"),
            journal,
            descriptor,
            entry.signed.clone(),
            config,
            remote,
            Some(daemon),
        ));
        active.insert(id, (entry.clone(), task));
        entry
    }
}

pub(crate) struct DaemonObserver {
    pair: Weak<ProviderChannels>,
    id: SetupId,
    pub(super) state: watch::Sender<ChannelState>,
    pub(super) signer: Secp256k1Signer,
    reads: Arc<Semaphore>,
    pub(super) routes: Option<watch::Receiver<hellas_chain::chain_dir::ChainDir>>,
    #[cfg(test)]
    permits_acquired: Arc<std::sync::atomic::AtomicUsize>,
}

impl DaemonObserver {
    pub(super) async fn permit(&self) -> tokio::sync::SemaphorePermit<'_> {
        let permit = self
            .reads
            .acquire()
            .await
            .expect("observer semaphore stays open");
        #[cfg(test)]
        self.permits_acquired.fetch_add(1, Ordering::AcqRel);
        permit
    }
    pub(super) async fn publish(&self, client: &ChannelObserver, admission: PaidChannelAdmission) {
        let ready = client.readiness().await.is_ok();
        let changed = self.state.send_if_modified(|state| {
            if let ChannelState::Funded(_, previous, confirmed) = state
                && (*previous != admission || *confirmed != ready)
            {
                *previous = admission;
                *confirmed = ready;
                return true;
            }
            false
        });
        if changed && let Some(pair) = self.pair.upgrade() {
            pair.notify_routes();
        }
    }

    /// Releases the channel's journal before it leaves the active set: an
    /// open that no longer finds the channel there reads its journal, and
    /// should find its settlement there, not a live writer.
    pub(super) async fn finish(&self, floor: u64) {
        let state = self.state.borrow().clone();
        release(state).await;
        if let Some(pair) = self.pair.upgrade() {
            let mut active = pair.active.lock().unwrap();
            pair.floor.fetch_max(floor, Ordering::Release);
            active.remove(&self.id);
            pair.generation.fetch_add(1, Ordering::Release);
            drop(active);
            pair.notify_routes();
        }
        self.state.send_replace(ChannelState::Ended);
    }

    /// Stop on a journal error. The entry stays so no second channel is funded
    /// beside one that may still hold funds; routes report the reason.
    pub(super) fn fail(&self, error: &impl std::fmt::Display) {
        tracing::error!(%error, "paid channel observer stopped");
        self.state
            .send_replace(ChannelState::Failed(error.to_string().into()));
        if let Some(pair) = self.pair.upgrade() {
            pair.notify_routes();
        }
    }
}

/// Closes the journal a channel's state holds, for every handle sharing it.
async fn release(state: ChannelState) {
    match state {
        ChannelState::Funded(mut client, _, _) => {
            if let Err(error) = client.close().await {
                tracing::warn!(%error, "paid client journal did not close cleanly");
            }
        }
        ChannelState::Armed(setup) => setup.close().await,
        ChannelState::Ended | ChannelState::Failed(_) => {}
    }
}

pub(crate) enum ObserverJournal {
    Setup(SetupService),
    Channel(ChannelObserver),
}

impl ObserverJournal {
    pub(super) async fn cursor(&self) -> Result<u64> {
        match self {
            Self::Setup(setup) => Ok(setup.state().await?.observed_height().unwrap_or(0)),
            Self::Channel(client) => Ok(client.with_state(|s| s.cursor().0).await?),
        }
    }
}

/// Check whether `remote` has applied at least `channel_floor`, bounded by
/// `deadline` and [`MOUNT_HEIGHT_CHECK_BOUND`].
pub(super) async fn check_mounted_floor(
    context: &commonware_runtime::tokio::Context,
    deadline: std::time::SystemTime,
    channel_floor: u64,
    remote: &RemoteLightClient,
) -> bool {
    let check_deadline = deadline.min(context.current() + MOUNT_HEIGHT_CHECK_BOUND);
    matches!(
        within(
            context,
            Some(check_deadline),
            "mounted channel height check",
            async {
                crate::client_chain::applied_height(remote)
                    .await
                    .map_err(PaidClientError::from)
            },
        )
        .await,
        Ok(height) if height >= channel_floor
    )
}

/// Ensure the chain source has applied at least `channel_floor`, reselecting a
/// source at `channel_floor.max(verified_height)` if the setup source is behind
/// or silent. Shared by scoped (`CloseAt::Horizon`) and daemon setup transitions.
pub(super) async fn ensure_channel_floor(
    config: &WorkConfig,
    context: &commonware_runtime::tokio::Context,
    deadline: std::time::SystemTime,
    channel_floor: u64,
    remote: RemoteLightClient,
    chain: WorkBlocks<RemoteLightClient>,
) -> Result<(RemoteLightClient, WorkBlocks<RemoteLightClient>)> {
    let floor = channel_floor.max(remote.verified_height());
    if check_mounted_floor(context, deadline, channel_floor, &remote).await {
        Ok((remote, chain.with_min_height(floor)))
    } else {
        let remote = crate::client_chain::connect_at(config, context, deadline, floor).await?;
        let chain = WorkBlocks::new(remote.clone()).with_min_height(floor);
        Ok((remote, chain))
    }
}

/// Mount a one-shot (`CloseAt::Horizon`) channel inline in the opening future so
/// cancellation releases its journal lock synchronously, then hand ongoing
/// observation to an [`ObservedChannel`].
#[expect(
    clippy::too_many_arguments,
    reason = "initial scoped observation takes the setup, policy, source, credentials and deadline"
)]
pub(super) fn mount_scoped_channel<'a>(
    setup_service: &'a SetupService,
    policy: &'a ProviderChannelPolicy,
    chain: WorkBlocks<RemoteLightClient>,
    remote: RemoteLightClient,
    args: &'a PaidWorkOptions,
    settlement_key: Secp256k1Signer,
    signed: SignedPaidOffer,
    open: &'a mut Deadline,
) -> futures::future::BoxFuture<'a, Result<(ClientService, Arc<ObservedChannel>)>> {
    Box::pin(async move {
        let config = &args.config;
        let context = &*args.context;
        let deadline = open.at;
        let result = async {
            let mut blocks = chain.client().finalized_blocks().await?;
            loop {
                if let Some(store) = observe_setup(
                    setup_service,
                    &chain,
                    Some(&mut blocks),
                    None,
                    context,
                    config,
                )
                .await?
                {
                    let channel = store.state().channel();
                    let descriptor = policy.admit(channel.edge(), *channel.payment_terms())?;
                    return Ok::<_, PaidClientError>((store, descriptor));
                }
                blocks.next().await?;
            }
        }
        .await;
        setup_service.close().await;
        let (mounted, descriptor) = result?;
        let channel_floor = mounted.state().cursor().0;
        let (mut remote, chain) =
            ensure_channel_floor(config, context, deadline, channel_floor, remote, chain).await?;
        open.chain = Some(remote.clone());
        let mut blocks = remote.watch_finalized();
        let snapshot = crate::client_chain::read_applied(&mut blocks, || {
            chain.work_channel_snapshot(WorkChannelQuery {
                edge: descriptor.channel().edge(),
                funding: Default::default(),
            })
        })
        .await?;
        let ready = descriptor.check_ready(&snapshot.observed_channel()).ok();
        let initially_ready = ready.is_some();
        let client = ClientService::new(
            args.context.child("paid_channel"),
            PaidEndpoint::recover(mounted, settlement_key)?,
        );
        if snapshot.edge().is_some() {
            client
                .observer()
                .drive()?
                .advance_close(&snapshot.observed_channel(), &chain)
                .await?;
        } else {
            // The observer recovers the Close from the blocks this journal missed.
            client
                .observer()
                .observe_absence(snapshot.query().edge, &snapshot.observed_channel())
                .await?;
        }
        if let Some(ready) = ready {
            // A recovered cursor needs a newer finalized height to renew admission.
            match client.observer().observe_ready(ready).await {
                Ok(()) | Err(hellas_channel::work::EndpointError::ObservationStale) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if initially_ready {
            // Keep initial observation in the opening future. Cancellation must
            // release this journal before a caller can immediately reopen it.
            let mut source_config = config.clone();
            async {
                let mut health = SourceHealth::default();
                let mut history = None;
                let mut history_source = None;
                while client.readiness().await.is_err()
                    && !client.with_state(|state| state.is_closing()).await?
                {
                    let cursor = client.with_state(|state| state.cursor().0).await?;
                    let chain = WorkBlocks::new(remote.clone()).with_min_height(cursor);
                    let observer = client.observer();
                    let observed = observe_client(
                        &observer,
                        &descriptor,
                        &chain,
                        &mut health,
                        (&mut history, &mut history_source),
                        Some(config),
                        context,
                        CloseAt::Horizon,
                    )
                    .await;
                    if observed.is_ok() && client.readiness().await.is_err() {
                        next_wake(
                            context,
                            Some(&mut blocks),
                            OBSERVATION_POLL,
                            observer.defense_requested(),
                        )
                        .await;
                    }
                    if let Err(error) = observed {
                        observer.suspend().await?;
                        tracing::debug!(%error, "paid client observation unavailable");
                        match observation_source(
                            &mut source_config,
                            context,
                            deadline,
                            health.reconnect_floor(cursor).max(remote.verified_height()),
                            true,
                        )
                        .await
                        {
                            Ok(next) => {
                                blocks = next.watch_finalized();
                                open.chain = Some(next.clone());
                                remote = next;
                            }
                            Err(error) => {
                                tracing::debug!(%error, "waiting for a verified remote chain source")
                            }
                        }
                    }
                }
                Ok::<_, PaidClientError>(())
            }
            .await?;
        }
        let channel = ObservedChannel::start_scoped(
            &args.context,
            &client,
            descriptor,
            signed,
            config.clone(),
            remote,
        );
        Ok((client, channel))
    })
}
