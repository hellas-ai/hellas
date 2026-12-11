//! The daemon keeps the payer journal from the first exported payment signature
//! until certified settlement, even when the provider or its route goes away.
use super::*;
use hellas_channel::model::offer::SignedPaidOffer;
use hellas_channel::work_store::{Channel, ChannelStore, SetupEnd};
use hellas_kernel::Side;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, Weak};
use tokio::sync::{Semaphore, watch};

// A block can wake every channel at once. The permit covers its certified
// reads and submissions, never the wait for the next block or a provider.
const OBSERVATION_CONCURRENCY: usize = 8;

pub(crate) struct PayerChannels {
    pairs: Mutex<BTreeMap<(PathBuf, iroh::EndpointId), Arc<ProviderChannels>>>,
    reads: Arc<Semaphore>,
}

impl Default for PayerChannels {
    fn default() -> Self {
        Self {
            pairs: Default::default(),
            reads: Arc::new(Semaphore::new(OBSERVATION_CONCURRENCY)),
        }
    }
}

impl PayerChannels {
    pub(crate) fn provider(
        &self,
        config: &WorkConfig,
        node: iroh::EndpointId,
    ) -> Arc<ProviderChannels> {
        let mut pairs = self.pairs.lock().unwrap();
        pairs
            .entry((config.chain.as_path().to_owned(), node))
            .or_insert_with(|| Arc::new(ProviderChannels::new(self.reads.clone())))
            .clone()
    }

    pub(crate) async fn restore(
        &self,
        context: &commonware_runtime::tokio::Context,
        root: &StoreLocation,
        config: &WorkConfig,
        content: &hellas_store::content::DiskStore,
        owner: hellas_auth::authority::PrincipalId,
        signer: &Secp256k1Signer,
    ) -> Result<()> {
        let found = hellas_channel::work_store::discover_setups(root, config.network()).await?;
        if !found.unidentified.is_empty() {
            return Err(PaidClientError::MissingState("unidentified client journal"));
        }
        let verifier = Secp256k1Verifier::new();
        for entry in found
            .setups
            .into_iter()
            .filter(|entry| entry.side == Side::A)
        {
            let mut store = SetupStore::open_existing(
                root,
                config.network(),
                entry.setup_id,
                Side::A,
                &verifier,
            )
            .await?;
            let state = store.state();
            let Some(descriptor) = state.close_descriptor().cloned() else {
                continue;
            };
            if matches!(
                state.end(),
                Some(SetupEnd::Aborted(_) | SetupEnd::Faulted(_))
            ) {
                continue;
            }
            let signed = state
                .offer()
                .ok_or(PaidClientError::MissingState("client offer"))?
                .1
                .clone();
            let address = hellas_client::ProviderAddress::of(&signed.offer().provider)?;
            let journal = match state.origin() {
                Some(origin) => {
                    // Complete is durable before the channel journal is first opened.
                    let journal = ChannelStore::open(
                        root,
                        descriptor.channel().clone(),
                        Side::A,
                        origin,
                        content.clone(),
                        &verifier,
                    )
                    .await?;
                    // A settled channel only raises the source floor, whoever signed it.
                    if journal.state().is_settled() {
                        self.provider(config, address.node)
                            .floor
                            .fetch_max(journal.state().cursor().0, Ordering::Release);
                        continue;
                    }
                    Some(journal)
                }
                None => None,
            };
            signed.check()?;
            check_client_party(&signed.offer().proposal, owner, signer)?;
            if config.chain.client_journals(&address.to_string()).as_path() != root.as_path() {
                return Err(PaidClientError::InputMismatch("provider journal directory"));
            }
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
            self.provider(config, address.node)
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
pub(super) enum ChannelState {
    Armed(SetupService),
    Funded(ClientService, PaidChannelAdmission, bool),
    Ended,
    /// The observer stopped on a journal error. The channel may still hold
    /// funds, so it keeps its place and refuses work until the daemon restarts.
    Failed(Arc<str>),
}

pub(crate) struct ObservedChannel {
    pub(crate) exchanges: tokio::sync::Mutex<()>,
    pub(crate) jobs: tokio::sync::RwLock<()>,
    pub(super) signed: SignedPaidOffer,
    pub(crate) descriptor: WorkChannelDescriptor,
    state: watch::Receiver<ChannelState>,
}

impl ObservedChannel {
    /// Waits until the observer stops and returns why the channel takes no more work.
    pub(crate) async fn stopped(&self) -> PaidClientError {
        let mut state = self.state.clone();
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
        let mut state = self.state.clone();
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
    routes: Mutex<Vec<Weak<crate::Backend>>>,
    generation: std::sync::atomic::AtomicU64,
    pub(super) opening: tokio::sync::Mutex<()>,
    reads: Arc<Semaphore>,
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
            let state = entry.state.borrow().clone();
            release(state).await;
        }
    }
    fn new(reads: Arc<Semaphore>) -> Self {
        Self {
            active: Default::default(),
            floor: Default::default(),
            routes: Default::default(),
            generation: Default::default(),
            opening: Default::default(),
            reads,
        }
    }
    pub(super) fn current(&self) -> Result<Option<Arc<ObservedChannel>>> {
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

    pub(crate) fn register(&self, backend: &Arc<crate::Backend>) {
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
        let refusal = match &*entry.state.borrow() {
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
    pub(super) fn start(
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
            state: receiver,
        });
        let daemon = DaemonObserver {
            pair: Arc::downgrade(self),
            id,
            state,
            signer: signer.clone(),
            reads: self.reads.clone(),
        };
        let mut active = self.active.lock().unwrap();
        let task = tokio::spawn(run_observer(
            context.child("paid_observer"),
            journal,
            descriptor,
            config.clone(),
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
}

impl DaemonObserver {
    pub(super) async fn permit(&self) -> tokio::sync::SemaphorePermit<'_> {
        self.reads
            .acquire()
            .await
            .expect("observer semaphore stays open")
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
