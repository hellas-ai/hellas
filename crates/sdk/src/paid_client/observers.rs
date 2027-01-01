//! The daemon keeps each bought channel from the first exported payment signature
//! until certified settlement, even when the provider or its route goes away.
use super::*;
use hellas_channel::model::offer::SignedPaidOffer;
use hellas_channel::work_store::ChannelStore;
use hellas_kernel::Side;
use std::collections::{BTreeMap, BTreeSet};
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
        config: &WorkConfig,
        content: &hellas_store::content::DiskStore,
        owner: hellas_auth::authority::PrincipalId,
        signer: &Secp256k1Signer,
    ) -> Result<()> {
        let setups = config.setups(Side::A);
        for setup in setups.all().await? {
            if setup.expired() {
                continue;
            }
            let signed = setup.offer().clone();
            let descriptor = setup.descriptor().clone();
            let node = hellas_client::ProviderAddress::of(&signed.offer().provider)?.node;
            let channel = match setup.origin() {
                Some(origin) => {
                    let channel = ChannelStore::open(
                        &setups,
                        descriptor.channel().clone(),
                        origin,
                        content.clone(),
                        &Secp256k1Verifier::new(),
                    )
                    .await?;
                    // A settled channel only raises the source floor, whoever signed it.
                    if channel.state().is_settled() {
                        self.provider(config, node)
                            .floor
                            .fetch_max(channel.state().cursor().0, Ordering::Release);
                        continue;
                    }
                    Some(channel)
                }
                None => None,
            };
            check_client_party(&signed.offer().proposal, owner, signer.party_key())?;
            let pair = self.provider(config, node);
            let initial = if let Some(channel) = channel {
                ChannelState::Funded(payer(context, channel, signer)?, false)
            } else {
                let resources = SetupResources {
                    signer: signer.clone(),
                    content: content.clone(),
                };
                ChannelState::Armed(setups.open(setup.setup_id(), resources).await?.0)
            };
            pair.start(context, initial, descriptor, signed, config, signer, None);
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

#[derive(Clone)]
pub(super) enum ChannelState {
    Armed(SetupDriver),
    /// The observer has confirmed readiness or found the channel closing.
    Funded(ClientService, bool),
    Ended,
    /// The observer stopped on a store error. The channel may still hold
    /// funds, so it keeps its place and refuses work until the daemon restarts.
    Failed(Arc<str>),
}

pub(crate) struct ObservedChannel {
    pub(crate) proposals: tokio::sync::Mutex<()>,
    // Its own lock, so a slow proposal never holds up a payment.
    pub(crate) payments: tokio::sync::Mutex<()>,
    carrying: Mutex<BTreeSet<Digest>>,
    /// A task of [`ProviderChannels::recover`] runs. Only its holder of
    /// `proposals` clears this, so it covers every proposal sent before.
    recovering: AtomicBool,
    /// The provider refused a payment for good. Every later payment would
    /// have to follow that one, so the channel takes no more jobs.
    pub(crate) unpayable: AtomicBool,
    pub(super) signed: SignedPaidOffer,
    pub(crate) descriptor: WorkChannelDescriptor,
    state: watch::Receiver<ChannelState>,
}

pub(crate) struct CarriedJob {
    channel: Arc<ObservedChannel>,
    work: Digest,
}

impl Drop for CarriedJob {
    fn drop(&mut self) {
        self.channel.carrying.lock().unwrap().remove(&self.work);
    }
}

impl ObservedChannel {
    pub(crate) fn ready(&self) -> bool {
        matches!(*self.state.borrow(), ChannelState::Funded(_, true))
    }

    // The caller holds the proposals lock until the job has a carrier.
    pub(crate) fn carry(self: &Arc<Self>, work: Digest) -> Option<CarriedJob> {
        self.carrying
            .lock()
            .unwrap()
            .insert(work)
            .then(|| CarriedJob {
                channel: self.clone(),
                work,
            })
    }

    /// Waits until the observer stops and returns why the channel takes no more work.
    pub(crate) async fn stopped(&self) -> PaidClientError {
        let mut state = self.state.clone();
        let _ = state
            .wait_for(|state| matches!(state, ChannelState::Ended | ChannelState::Failed(_)))
            .await;
        match &*state.borrow() {
            ChannelState::Failed(reason) => self.unobserved(reason),
            _ => PaidClientError::NoRetainedChannel,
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
            && let Some(request) = setup.state().await?.request()
        {
            tokio::select! {
                result = exchange_setup(context, dialer, &setup, request) => result?,
                changed = state.wait_for(|state| !matches!(state, ChannelState::Armed(_))) => {
                    changed.map_err(|_| PaidClientError::NoRetainedChannel)?;
                }
            }
        }
        loop {
            match state.borrow_and_update().clone() {
                ChannelState::Ended => return Err(PaidClientError::NoRetainedChannel),
                ChannelState::Failed(reason) => return Err(self.unobserved(&reason)),
                ChannelState::Funded(client, true) => {
                    return Ok(client);
                }
                ChannelState::Armed(_) | ChannelState::Funded(_, false) => {}
            }
            state
                .changed()
                .await
                .map_err(|_| PaidClientError::NoRetainedChannel)?;
        }
    }
}

fn pending(state: &Channel) -> Option<Digest> {
    if state.is_closing() {
        return None;
    }
    state.job_book().pending_proposal()
}

fn leftovers(endpoint: &PaidEndpoint) -> impl Iterator<Item = Digest> + '_ {
    endpoint
        .unacknowledged_payment()
        .into_iter()
        .chain(unfinished(endpoint.state()).map(JobState::work_id))
}

impl PaidWorkSession {
    async fn owes(&self, work: Digest) -> Result<bool> {
        let mut client = self.client.clone();
        let endpoint = client.client().await?;
        Ok(leftovers(&endpoint).any(|left| left == work))
    }

    /// Has the provider answer an earlier proposal that never got its reply,
    /// so that the next one can follow. Returns whether that job now runs.
    pub(crate) async fn answer_pending(&self) -> Result<bool> {
        let Some(work) = self.with_state(pending).await? else {
            return Ok(false);
        };
        match resume_work_proposal(
            self.dialer.work().await?,
            &mut self.client.clone(),
            work,
            &empty_content(),
            &Default::default(),
        )
        .await
        {
            Ok(_) => Ok(true),
            Err(hellas_channel::work::ProposeError::Refused { .. }) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

type Active = BTreeMap<SetupId, (Arc<ObservedChannel>, tokio::task::JoinHandle<()>)>;

pub(crate) struct ProviderChannels {
    active: Mutex<Active>,
    recovery: Mutex<Option<tokio::task::JoinSet<()>>>,
    floor: std::sync::atomic::AtomicU64,
    routes: Mutex<Vec<Weak<crate::Backend>>>,
    pub(crate) opening: tokio::sync::Mutex<()>,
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
        let recovery = self.recovery.lock().unwrap().take();
        if let Some(mut tasks) = recovery {
            tasks.shutdown().await;
        }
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
            recovery: Mutex::new(Some(Default::default())),
            floor: Default::default(),
            routes: Default::default(),
            opening: Default::default(),
            reads,
        }
    }
    pub(super) fn observed(&self, id: SetupId) -> Option<Arc<ObservedChannel>> {
        self.active
            .lock()
            .unwrap()
            .get(&id)
            .map(|(entry, _)| entry.clone())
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
            backend.observer_failed();
        }
    }

    pub(crate) fn check(&self) -> Result<()> {
        for (entry, _) in self.active.lock().unwrap().values() {
            if let ChannelState::Failed(reason) = &*entry.state.borrow() {
                return Err(entry.unobserved(reason));
            }
        }
        Ok(())
    }

    pub(crate) fn entries(&self) -> Vec<Arc<ObservedChannel>> {
        self.active
            .lock()
            .unwrap()
            .values()
            .map(|(entry, _)| entry.clone())
            .collect()
    }

    pub(crate) async fn admitting(&self) -> Result<Option<Arc<ObservedChannel>>> {
        self.check()?;
        let mut funded = None;
        let mut armed = None;
        for entry in self.entries() {
            let state = entry.state.borrow().clone();
            match state {
                ChannelState::Armed(_) => armed = Some(entry),
                ChannelState::Funded(client, _) if !entry.unpayable.load(Ordering::Relaxed) => {
                    if let Some(height) = client
                        .with_state(|s| {
                            s.admits_job(entry.descriptor.fixed_price())
                                .then(|| s.origin_height())
                        })
                        .await?
                        && funded.as_ref().is_none_or(|(best, _)| height >= *best)
                    {
                        funded = Some((height, entry));
                    }
                }
                ChannelState::Funded(..) | ChannelState::Ended | ChannelState::Failed(_) => {}
            }
        }
        Ok(funded.map(|(_, entry)| entry).or(armed))
    }

    fn spawn(&self, task: impl Future<Output = Result<()>> + Send + 'static) {
        if let Some(tasks) = self.recovery.lock().unwrap().as_mut() {
            while tasks.try_join_next().is_some() {}
            tasks.spawn(async move {
                if let Err(error) = task.await {
                    tracing::warn!(%error, "resuming retained paid work");
                }
            });
        }
    }

    /// The caller holds the proposals lock. Earlier jobs do not wait for the provider
    /// to answer an earlier proposal.
    pub(crate) async fn take_up(
        &self,
        channel: &Arc<ObservedChannel>,
        session: &Arc<PaidWorkSession>,
    ) -> Result<()> {
        self.finish_leftovers(channel, session).await?;
        if session.answer_pending().await? {
            self.finish_leftovers(channel, session).await?;
        }
        Ok(())
    }

    async fn finish_leftovers(
        &self,
        channel: &Arc<ObservedChannel>,
        session: &Arc<PaidWorkSession>,
    ) -> Result<()> {
        let mut client = session.client.clone();
        let endpoint = client.client().await?;
        for work in leftovers(&endpoint) {
            if let Some(job) = channel.carry(work) {
                self.finish(session.clone(), job);
            }
        }
        Ok(())
    }

    /// Works on a job nobody waits for until it is done, too late, or fails
    /// in a way that time does not cure.
    pub(crate) fn finish(&self, session: Arc<PaidWorkSession>, job: CarriedJob) {
        self.spawn(async move {
            while session.owes(job.work).await? {
                let result = tokio::select! {
                    refusal = job.channel.stopped() => return Err(refusal),
                    result = session.recover_job(job.work) => result,
                };
                match result {
                    Err(error) if may_pass(&error) => {
                        tracing::debug!(work = %job.work, %error, "trying retained paid work again");
                    }
                    result => return result,
                }
                session.args.context.sleep(OBSERVATION_SETUP_POLL).await;
            }
            Ok(())
        });
    }

    /// Gives work that no request waits for an owner. One task per channel
    /// tries until every job and proposal has ended or has its own owner, or
    /// it fails in a way that time does not cure.
    pub(crate) fn recover(&self, paid: &crate::PaidBackend, channel: Arc<ObservedChannel>) {
        let ChannelState::Funded(mut client, _) = channel.state.borrow().clone() else {
            return;
        };
        if channel.recovering.swap(true, Ordering::Relaxed) {
            return;
        }
        let paid = paid.clone();
        self.spawn(async move {
            loop {
                let attempt = async {
                    let _turn = channel.proposals.lock().await;
                    let result = Self::take_up_unowned(&paid, &channel, &mut client).await;
                    let again = matches!(&result, Err(error) if may_pass(error));
                    channel.recovering.store(again, Ordering::Relaxed);
                    result
                };
                let result = tokio::select! {
                    refusal = channel.stopped() => return Err(refusal),
                    result = attempt => result,
                };
                match result {
                    Err(error) if may_pass(&error) => {
                        tracing::debug!(%error, "trying to take up retained paid work again");
                    }
                    result => return result,
                }
                paid.options.context.sleep(OBSERVATION_SETUP_POLL).await;
            }
        });
    }

    async fn take_up_unowned(
        paid: &crate::PaidBackend,
        channel: &Arc<ObservedChannel>,
        client: &mut ClientService,
    ) -> Result<()> {
        {
            let endpoint = client.client().await?;
            let carried = channel.carrying.lock().unwrap();
            if pending(endpoint.state()).is_none()
                && leftovers(&endpoint).all(|work| carried.contains(&work))
            {
                return Ok(());
            }
        }
        let session = Self::session(paid, channel).await?;
        paid.channels.take_up(channel, &session).await
    }

    async fn session(
        paid: &crate::PaidBackend,
        channel: &ObservedChannel,
    ) -> Result<Arc<PaidWorkSession>> {
        let id = channel.signed.offer().proposal.setup_id();
        let mut args = paid.options.clone();
        args.expected_price = channel.descriptor.fixed_price();
        PaidWorkSession::open_inner(
            args,
            paid.dialer.clone(),
            paid.settlement_key.clone(),
            paid.owner.clone(),
            OpenIntent {
                bound: Some(id),
                channels: Some(&paid.channels),
                ..Default::default()
            },
            SessionFundingOptions::default(),
            None,
        )
        .await
        .map(Arc::new)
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
        let target = match &initial {
            ChannelState::Armed(setup) => ObserverTarget::Setup(setup.clone()),
            ChannelState::Funded(client, _) => ObserverTarget::Channel(client.observer()),
            ChannelState::Ended | ChannelState::Failed(_) => unreachable!(),
        };
        let (state, receiver) = watch::channel(initial);
        let entry = Arc::new(ObservedChannel {
            proposals: Default::default(),
            payments: Default::default(),
            carrying: Default::default(),
            recovering: Default::default(),
            unpayable: Default::default(),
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
            target,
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
    pub(super) async fn publish(&self, client: &ChannelObserver, closing: bool) {
        let ready = closing || client.readiness().await.is_ok();
        self.state.send_if_modified(|state| {
            if let ChannelState::Funded(_, confirmed) = state
                && *confirmed != ready
            {
                *confirmed = ready;
                return true;
            }
            false
        });
    }

    /// Releases the channel before it leaves the active set: an open that no
    /// longer finds it there reads the database, and should find its
    /// settlement there, not a live holder.
    pub(super) async fn finish(&self, floor: u64) {
        let state = self.state.borrow().clone();
        release(state).await;
        if let Some(pair) = self.pair.upgrade() {
            let mut active = pair.active.lock().unwrap();
            pair.floor.fetch_max(floor, Ordering::Release);
            active.remove(&self.id);
        }
        self.state.send_replace(ChannelState::Ended);
    }

    /// The entry stays so routes report the store error and refuse work.
    pub(super) fn fail(&self, error: &impl std::fmt::Display) {
        tracing::error!(%error, "paid channel observer stopped");
        self.state
            .send_replace(ChannelState::Failed(error.to_string().into()));
        if let Some(pair) = self.pair.upgrade() {
            pair.notify_routes();
        }
    }
}

/// Closes the channel a state holds, for every handle sharing it.
async fn release(state: ChannelState) {
    match state {
        ChannelState::Funded(mut client, _) => {
            if let Err(error) = client.close().await {
                tracing::warn!(%error, "paid client channel did not close cleanly");
            }
        }
        ChannelState::Armed(_) | ChannelState::Ended | ChannelState::Failed(_) => {}
    }
}

pub(crate) enum ObserverTarget {
    Setup(SetupDriver),
    Channel(ChannelObserver),
}

impl ObserverTarget {
    pub(super) async fn cursor(&self) -> Result<u64> {
        match self {
            Self::Setup(_) => Ok(0),
            Self::Channel(client) => Ok(client.with_state(|s| s.cursor().0).await?),
        }
    }
}
