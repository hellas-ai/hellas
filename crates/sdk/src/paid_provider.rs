//! Shared provider routing and certified-read clock for paid work.
use commonware_runtime::{Clock as _, Supervisor as _};
use hellas_private::StoreLocation;
use hellas_rpc::pb::work::Refusable;

mod offers;
use crate::work_router::{UnmountedWork, not_ready};
use futures::future::BoxFuture;
use hellas_auth::Digest;
use hellas_chain::work_blocks::advance_paid_work_clock;
use hellas_chain::work_view::ChannelHistory;
use hellas_chain::{FinalizedWorkView, WorkBlocks, WorkChannelQuery, WorkChannelSnapshot};
use hellas_channel::model::bundle::SetupId;
use hellas_channel::model::setup::{ProviderChannelPolicy, ReadyChannel, WorkChannelDescriptor};
use hellas_channel::work::admission::{BackendKey, WorkPermit};
use hellas_channel::work::{AcceptExecution, BackendFault};
use hellas_channel::work::{
    CloseEndpoint, OBSERVATION_MAX_AGE, OBSERVATION_POLL, OBSERVATION_SETUP_POLL, RunError,
    RunOutcome, WorkBackend, WorkService, run_accepted_work,
};
use hellas_channel::work_close::{CloseProgress, TxSink};
use hellas_channel::work_handshake::{PaymentAdmission, SetupEndpoint, SetupService};
use hellas_channel::work_open::{SetupAdvance, SetupDriveError, SetupProgress, SetupQuery};
use hellas_channel::work_store::setup::SetupEnd;
use hellas_channel::work_store::{ChannelStore, SetupStore, discover_setups};
use hellas_kernel::{NetworkId, Secp256k1Signer, Secp256k1Verifier};
use hellas_rpc::call::{WithTrailer, with_trailer as wt};
use hellas_rpc::pb::work::{
    AcceptWorkRequest, AcceptWorkResponse, AdmitCertificateRequest, AdmitCertificateResponse,
    ExchangeSetupRequest, ExchangeSetupResponse, FundingKind, GetStandingRequest,
    GetStandingResponse, StreamResultRequest, WorkRoute,
};
use hellas_rpc::services::work::WorkHandler;
use hellas_rpc::services::work_setup::WorkSetupHandler;
use hellas_wire::peers::PeerId;
use hellas_wire::{TransportContext, WireStatus};
use offers::{AutomaticOffers, OfferAllocator};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::sync::oneshot;
use tracing::{Instrument as _, debug, info, warn};
/// Provider observation and recovery failures preserve their typed causes.
#[derive(Debug, thiserror::Error)]
pub enum PaidProviderError {
    #[error(transparent)]
    ContentBinding(#[from] std::io::Error),
    #[error(transparent)]
    Store(#[from] hellas_channel::work_store::WorkStoreError),
    #[error("provider setup has no durable offer or its signing identity differs")]
    InvalidOffer,
    #[error("channel journal has no recovered setup binding: {}", path.display())]
    UnmatchedChannel { path: PathBuf },
    #[error("paid-work observer task failed")]
    Task(#[from] tokio::task::JoinError),
    #[error(transparent)]
    Mount(#[from] MountError),
    #[error("channel has no admission descriptor")]
    NoDescriptor,
    #[error("no finalized channel snapshot is available")]
    NoSnapshot,
    #[error("finalized snapshot names another channel")]
    WrongSnapshot,
    #[error("accepted work has no execution backend")]
    NoBackend,
    #[error(transparent)]
    BlockSource(#[from] hellas_channel::work_close::BlockSourceError),
    #[error(transparent)]
    Endpoint(#[from] hellas_channel::work::EndpointError),
    #[error(transparent)]
    Setup(#[from] hellas_channel::model::setup::WorkSetupError),
    #[error(transparent)]
    SetupDrive(#[from] SetupDriveError),
    #[error(transparent)]
    Query(#[from] hellas_chain::QueryError),
    #[error(transparent)]
    CatchUp(#[from] hellas_channel::work_close::CatchUpError),
    #[error("cannot discover work journals under {}: {source}", path.display())]
    Discover {
        path: PathBuf,
        source: hellas_channel::work_store::WorkStoreError,
    },
}

/// Validated configuration for driving provider journals.
#[derive(Clone)]
pub struct WorkRunnerConfig {
    pub chain: hellas_chain::chain_dir::ChainDir,
    /// The key every settlement this node signs is signed with.
    pub settlement_key: Secp256k1Signer,
    /// The runtime the journals' channels, setups and offers are timed on.
    pub context: Arc<commonware_runtime::tokio::Context>,
}

impl WorkRunnerConfig {
    pub fn network(&self) -> NetworkId {
        self.chain.network()
    }
    pub fn journal_root(&self) -> StoreLocation {
        self.chain.provider_journals()
    }
}

/// Owns the observer through graceful shutdown, including cancellation of the caller.
pub struct WorkWatcher {
    settings: tokio::sync::watch::Sender<WorkSettings>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), MountError>>,
}
impl WorkWatcher {
    pub fn spawn(runner: ChainWorkRunner) -> Self {
        let (stop, stopped) = oneshot::channel();
        Self {
            stop: Some(stop),
            settings: runner.settings.clone(),
            task: tokio::spawn(runner.run(stopped)),
        }
    }

    pub(crate) fn configure(&self, chain: crate::work_config::WorkConfig, addresses: Vec<String>) {
        self.settings
            .send_replace(WorkSettings { chain, addresses });
    }

    pub async fn shutdown(&mut self) -> Result<(), PaidProviderError> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        (&mut self.task).await??;
        Ok(())
    }
}
impl Drop for WorkWatcher {
    fn drop(&mut self) {
        self.stop.take();
    }
}

/// Mount failures are distinct from a valid route with no matching channel.
#[derive(Debug, thiserror::Error)]
pub enum MountError {
    #[error(transparent)]
    Store(#[from] hellas_channel::work_store::WorkStoreError),
    #[error("offer allocation requires journal recovery: {0}")]
    OfferAllocation(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("offer worker failed")]
    OfferWorker(#[source] tokio::task::JoinError),
    #[error("payment mount lock is poisoned")]
    Poisoned,
    #[error("channel {0:?} is already mounted")]
    DuplicateChannel(Digest),
    #[error("setup for peer {peer:?} and setup {setup_id:?} is already mounted")]
    DuplicateSetup { peer: PeerId, setup_id: SetupId },
    #[error("missing work route")]
    MissingRoute,
    #[error("invalid funding kind")]
    FundingKind,
    #[error("invalid channel identity")]
    ChannelId,
    #[error(transparent)]
    Endpoint(#[from] hellas_channel::work::EndpointError),
}

impl From<MountError> for WireStatus {
    fn from(error: MountError) -> Self {
        use hellas_wire::WireCode;
        match error {
            MountError::MissingRoute | MountError::FundingKind | MountError::ChannelId => {
                Self::new(WireCode::InvalidArgument, error.to_string())
            }
            _ => Self::new(WireCode::Unavailable, "payment mounts are unavailable"),
        }
    }
}

type MountedChannels = BTreeMap<Digest, (PeerId, MountedWorkService)>;

/// Payment channels indexed by channel identity and bound to an authenticated peer.
/// The observer and request handlers share these mounts.
#[derive(Clone)]
pub struct MountedWork {
    mounted: Arc<Mutex<MountedChannels>>,
    changes: Arc<tokio::sync::Mutex<()>>,
    driver: Option<AcceptedWorkDriver>,
    setups: Arc<std::sync::OnceLock<MountedSetup>>,
    anchors: Arc<std::sync::OnceLock<Arc<offers::OfferChain>>>,
    mounted_changed: tokio::sync::watch::Sender<bool>,
    close: CloseRequests,
}

impl Default for MountedWork {
    fn default() -> Self {
        Self {
            mounted: Arc::new(Mutex::new(BTreeMap::new())),
            changes: Arc::new(tokio::sync::Mutex::new(())),
            driver: None,
            setups: Default::default(),
            anchors: Default::default(),
            mounted_changed: tokio::sync::watch::channel(true).0,
            close: Default::default(),
        }
    }
}

/// One channel to close, answered with whether the clock drives it.
type CloseRequest = (Digest, oneshot::Sender<bool>);

/// Where operator close requests reach the running clock: the sender of
/// the clock discovered last, if any.
#[derive(Clone, Default)]
struct CloseRequests(Arc<Mutex<Option<tokio::sync::mpsc::UnboundedSender<CloseRequest>>>>);

impl CloseRequests {
    /// Routes later requests to a new clock.
    fn attach(&self) -> tokio::sync::mpsc::UnboundedReceiver<CloseRequest> {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sender);
        receiver
    }
}

/// Type-erased runner for an accepted job.
type RunAcceptedWork = dyn Fn(
        WorkService,
        ReadyChannel,
        Digest,
        Option<WorkPermit>,
    ) -> BoxFuture<'static, Result<RunOutcome, RunError>>
    + Send
    + Sync;

type ReserveWork =
    dyn Fn(&BackendKey, hellas_auth::PublicKey) -> Result<WorkPermit, BackendFault> + Send + Sync;

/// Owns each accepted execution independently of requests and clock observations.
#[derive(Clone)]
struct AcceptedWorkDriver {
    run: Arc<RunAcceptedWork>,
    reserve: Arc<ReserveWork>,
    tasks: Arc<Mutex<BTreeMap<Digest, tokio::task::JoinHandle<()>>>>,
}

impl AcceptedWorkDriver {
    fn new<B>(backend: B) -> Self
    where
        B: WorkBackend + Send + Sync + 'static,
    {
        let backend = Arc::new(backend);
        let reserve = backend.clone();
        Self {
            run: Arc::new(move |service, ready, work_id, permit| {
                let backend = Arc::clone(&backend);
                Box::pin(async move {
                    run_accepted_work(&service, &ready, backend.as_ref(), work_id, permit).await
                })
            }),
            reserve: Arc::new(move |key, caller| reserve.try_admit(key, caller)),
            tasks: Default::default(),
        }
    }

    fn admission(&self, service: WorkService) -> AcceptExecution {
        let driver = self.clone();
        Box::new(move |input, caller, ready| {
            let permit = (driver.reserve)(&BackendKey::of(input)?, caller)?;
            Ok(Box::new(move |work| {
                driver.spawn(service, ready, work, Some(permit))
            }))
        })
    }

    /// Keep execution owners in the driver even if the draining caller disconnects.
    async fn shutdown(&self) {
        use std::{future::Future as _, pin::Pin, task::Poll};
        futures::future::poll_fn(|cx| {
            let mut tasks = self.tasks.lock().unwrap_or_else(|error| error.into_inner());
            tasks.retain(|_, task| Pin::new(task).poll(cx).is_pending());
            if tasks.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    fn spawn(
        &self,
        service: WorkService,
        ready: ReadyChannel,
        work_id: Digest,
        permit: Option<WorkPermit>,
    ) {
        let running = (self.run)(service, ready, work_id, permit);
        let span = hellas_rpc::request_span!(target: "hellas_request", "paid.provider.execute", hellas.work.id = ?work_id, otel.status_code = tracing::field::Empty);
        let mut tasks = match self.tasks.lock() {
            Ok(tasks) => tasks,
            Err(error) => error.into_inner(),
        };
        tasks.retain(|_, task| !task.is_finished());
        if tasks.contains_key(&work_id) {
            return;
        }
        tasks.insert(
            work_id,
            tokio::spawn(tracing::Instrument::instrument(
                async move {
                    match running.await {
                        Ok(RunOutcome::Completed { .. }) => {
                            debug!(?work_id, "the accepted paid job completed")
                        }
                        Ok(RunOutcome::Ready { .. }) => {
                            debug!(?work_id, "the accepted paid job was already complete")
                        }
                        Ok(RunOutcome::Running) => {
                            debug!(?work_id, "the accepted paid job was already running")
                        }
                        Ok(RunOutcome::Indeterminate) => {
                            warn!(
                                ?work_id,
                                "the accepted paid job is indeterminate after restart"
                            )
                        }
                        // `run_accepted_work` has already made backend and
                        // transcript faults terminal before returning them. The
                        // remaining errors have no node-local terminal policy;
                        // keep the exact failure visible to the operator.
                        Err(error) => {
                            tracing::Span::current().record("otel.status_code", "ERROR");
                            warn!(?work_id, %error, "the accepted paid job did not complete");
                        }
                    }
                },
                span,
            )),
        );
    }
}

/// A peer's local paid channel, admitted by its own certified observation.
#[derive(Clone)]
pub struct MountedWorkService {
    service: WorkService,
    driver: Option<AcceptedWorkDriver>,
    anchors: Arc<std::sync::OnceLock<Arc<offers::OfferChain>>>,
}

impl MountedWorkService {
    /// Submit jobs to the peer against this local side's capacity.
    pub fn payer(&self) -> hellas_channel::work::ClientService {
        self.service.payer()
    }

    async fn certifies(
        &self,
        anchor: hellas_kernel::WorkAnchor,
    ) -> hellas_channel::work::AnchorCertification {
        match self.anchors.get() {
            Some(source) => source.certifies(anchor).await,
            None => hellas_channel::work::AnchorCertification::Unavailable,
        }
    }
}

impl WorkHandler for MountedWorkService {
    async fn agree_close(
        &self,
        request: hellas_rpc::pb::work::AgreeCloseRequest,
        context: hellas_wire::TransportContext,
    ) -> Result<
        impl Into<hellas_rpc::call::WithTrailer<hellas_rpc::pb::work::AgreeCloseResponse>> + Send,
        hellas_wire::WireStatus,
    > {
        self.service.agree_close(request, context).await
    }

    async fn get_standing(
        &self,
        _request: GetStandingRequest,
        _context: TransportContext,
    ) -> Result<impl Into<WithTrailer<GetStandingResponse>> + Send, WireStatus> {
        Ok(GetStandingResponse::refused(not_ready()))
    }

    async fn accept_work(
        &self,
        request: AcceptWorkRequest,
        _context: TransportContext,
    ) -> Result<impl Into<WithTrailer<AcceptWorkResponse>> + Send, WireStatus> {
        let execution = self
            .driver
            .as_ref()
            .map(|driver| driver.admission(self.service.clone()));
        self.service
            .accept_with_anchor(&request, execution, |anchor| self.certifies(anchor))
            .await
    }

    async fn stream_result(
        &self,
        request: StreamResultRequest,
        context: TransportContext,
    ) -> Result<hellas_channel::work::PaidResultStream, WireStatus> {
        self.service.stream_result(request, context).await
    }

    async fn cancel_work(
        &self,
        request: hellas_rpc::pb::work::CancelWorkRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<hellas_rpc::pb::work::CancelWorkResponse>> + Send, WireStatus>
    {
        self.service.cancel_work(request, context).await
    }

    async fn admit_certificate(
        &self,
        request: AdmitCertificateRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<AdmitCertificateResponse>> + Send, WireStatus> {
        self.service.admit_certificate(request, context).await
    }
}

impl MountedWork {
    /// Asks the running clock to open a unilateral close of `channel` at its
    /// next certified read. Returns whether a clock drives that channel; a
    /// clock that has stopped answers no.
    pub async fn request_close(&self, channel: Digest) -> bool {
        let sender = self
            .close
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let (reply, answer) = oneshot::channel();
        match sender {
            Some(sender) if sender.send((channel, reply)).is_ok() => answer.await.unwrap_or(false),
            _ => false,
        }
    }

    pub(crate) async fn upload_stream(
        &self,
        requests: hellas_store::content::UploadRequests,
        context: TransportContext,
        cancellation: hellas_channel::work::admission::Cancellation,
    ) -> Result<hellas_rpc::call::ResponseStream<hellas_rpc::pb::content::UploadResponse>, WireStatus>
    {
        let upload = hellas_channel::content::WorkUpload::read(requests, &context).await?;
        let denied = || {
            WireStatus::new(
                hellas_wire::WireCode::PermissionDenied,
                "invalid Work content opening",
            )
        };
        let service = self
            .wait_handler(&context, upload.request().route.as_ref())
            .await
            .map_err(|_| denied())?
            .ok_or_else(denied)?;
        service
            .service
            .upload_opened_with_anchor(upload, context, cancellation, |anchor| {
                service.certifies(anchor)
            })
            .await
    }
    pub fn with_backend<B>(backend: B) -> Self
    where
        B: WorkBackend + Send + Sync + 'static,
    {
        Self {
            mounted: Arc::new(Mutex::new(BTreeMap::new())),
            changes: Arc::new(tokio::sync::Mutex::new(())),
            driver: Some(AcceptedWorkDriver::new(backend)),
            ..Self::default()
        }
    }

    /// Mounts one channel; duplicate identities are refused without replacement.
    pub async fn mount(&self, peer: PeerId, service: &WorkService) -> Result<(), MountError> {
        let _changes = self.changes.lock().await;
        let channel = service.with_state(|state| state.channel().id()).await?;
        let mut held = self.mounted.lock().map_err(|_| MountError::Poisoned)?;
        let std::collections::btree_map::Entry::Vacant(entry) = held.entry(channel) else {
            return Err(MountError::DuplicateChannel(channel));
        };
        entry.insert((
            peer,
            MountedWorkService {
                service: service.clone(),
                driver: self.driver.clone(),
                anchors: self.anchors.clone(),
            },
        ));
        Ok(())
    }

    /// Resolves an explicit route, also checking the transport-vouched peer.
    pub fn handler(
        &self,
        context: &TransportContext,
        route: Option<&WorkRoute>,
    ) -> Result<Option<MountedWorkService>, MountError> {
        let route = route.ok_or(MountError::MissingRoute)?;
        match FundingKind::try_from(route.funding_kind) {
            Ok(FundingKind::Payment) => {}
            Ok(FundingKind::Grant) => return Ok(None),
            _ => return Err(MountError::FundingKind),
        }
        let channel = <[u8; 32]>::try_from(route.channel_id.as_slice())
            .map(Digest::from_bytes)
            .map_err(|_| MountError::ChannelId)?;
        let Some(peer) = context
            .vouched_peer()
            .map(|peer| PeerId::from_bytes(peer.0))
        else {
            return Ok(None);
        };
        let held = self.mounted.lock().map_err(|_| MountError::Poisoned)?;
        Ok(held
            .get(&channel)
            .and_then(|(owner, mounted)| (*owner == peer).then(|| mounted.clone())))
    }

    /// A signed setup may finalize on the client before this clock mounts it.
    /// Only that authenticated peer's already-countersigned channel may wait.
    /// Unknown channels are refused immediately; no proposal is sent twice.
    pub async fn wait_handler(
        &self,
        context: &TransportContext,
        route: Option<&WorkRoute>,
    ) -> Result<Option<MountedWorkService>, MountError> {
        let mut changed = self.mounted_changed.subscribe();
        loop {
            if !*changed.borrow_and_update() {
                return Ok(None);
            }
            let mounted = self.handler(context, route)?;
            let pending = match (self.setups.get(), context.vouched_peer(), route) {
                (Some(setups), Some(peer), Some(route)) => {
                    let peer = PeerId::from_bytes(peer.0);
                    let services: Vec<_> = setups
                        .0
                        .lock()
                        .map_err(|_| MountError::Poisoned)?
                        .iter()
                        .filter(|((owner, _), _)| *owner == peer)
                        .map(|(_, service)| service.clone())
                        .collect();
                    let mut pending = false;
                    for service in services {
                        if let Ok(state) = service.state().await {
                            pending |= matches!(
                                state.end(),
                                None | Some(hellas_channel::work_store::setup::SetupEnd::Complete)
                            ) && state.close_descriptor().is_some_and(|descriptor| {
                                descriptor.channel().id().as_bytes() == route.channel_id.as_slice()
                            });
                        }
                    }
                    pending
                }
                _ => false,
            };
            if !pending {
                // Mounting can have completed while the setup was read.
                return self.handler(context, route);
            }
            if let Some(service) = mounted
                && service.service.readiness().await.is_ok()
            {
                return Ok(Some(service));
            }
            changed.changed().await.map_err(|_| MountError::Poisoned)?;
        }
    }

    pub(crate) fn stop_pending(&self) {
        self.mounted_changed.send_replace(false);
    }

    /// Returns a specific local payment service for journal inspection.
    pub fn service(
        &self,
        context: &TransportContext,
        channel: Digest,
    ) -> Result<Option<WorkService>, MountError> {
        Ok(self
            .handler(context, Some(&WorkRoute::payment(channel)))?
            .map(|mounted| mounted.service))
    }

    /// Stops admission, finishes accepted work, then closes the journals.
    /// Cancellation retains the mounts so shutdown can resume.
    pub async fn clear_all(&self) -> Result<(), MountError> {
        let _changes = self.changes.lock().await;
        let (channels, mut result) = {
            let (held, result) = match self.mounted.lock() {
                Ok(held) => (held, Ok(())),
                Err(error) => (error.into_inner(), Err(MountError::Poisoned)),
            };
            (
                held.values()
                    .map(|(_, channel)| channel.service.clone())
                    .collect::<Vec<_>>(),
                result,
            )
        };
        for service in &channels {
            service.quiesce().await?;
        }
        use hellas_channel::work_close::CloseChannel as _;
        let mut drivers = channels
            .iter()
            .map(|service| service.drive())
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(driver) = &self.driver {
            driver.shutdown().await;
        }
        for service in &channels {
            service.stop().await?;
        }
        for driver in &mut drivers {
            let closed = async {
                driver
                    .store()
                    .await
                    .map_err(|_| MountError::Poisoned)?
                    .close()
                    .await?;
                Ok::<_, MountError>(())
            }
            .await;
            result = result.and(closed);
        }
        let mut held = match self.mounted.lock() {
            Ok(held) => held,
            Err(error) => {
                result = Err(MountError::Poisoned);
                error.into_inner()
            }
        };
        held.clear();
        result
    }
}

/// Setups indexed by authenticated peer. Serving and driving share each journal.
#[derive(Clone, Debug, Default)]
pub struct MountedSetup(
    Arc<Mutex<BTreeMap<(PeerId, SetupId), SetupService>>>,
    Arc<std::sync::OnceLock<AutomaticOffers>>,
    Option<hellas_store::content::DiskStore>,
);

impl MountedSetup {
    /// Share the host store before discovering journals or mounting automatic offers.
    pub fn with_content_store(content: hellas_store::content::DiskStore) -> Self {
        Self(Default::default(), Default::default(), Some(content))
    }
    /// Mounts a distinct setup under its authenticated transport peer.
    pub fn mount(
        &self,
        peer: PeerId,
        setup_id: SetupId,
        service: &SetupService,
    ) -> Result<(), MountError> {
        let mut held = self.0.lock().map_err(|_| MountError::Poisoned)?;
        let std::collections::btree_map::Entry::Vacant(entry) = held.entry((peer, setup_id)) else {
            return Err(MountError::DuplicateSetup { peer, setup_id });
        };
        entry.insert(service.clone());
        Ok(())
    }
    /// Selects a setup using both the authenticated peer and explicit setup.
    pub fn service(
        &self,
        context: &TransportContext,
        setup_id: SetupId,
    ) -> Result<Option<SetupService>, MountError> {
        let Some(peer) = context
            .vouched_peer()
            .map(|peer| PeerId::from_bytes(peer.0))
        else {
            return Ok(None);
        };
        Ok(self
            .0
            .lock()
            .map_err(|_| MountError::Poisoned)?
            .get(&(peer, setup_id))
            .cloned())
    }
    async fn clear(&self, peer: PeerId, setup_id: SetupId) -> Result<(), MountError> {
        let setup = self
            .0
            .lock()
            .map_err(|_| MountError::Poisoned)?
            .remove(&(peer, setup_id));
        if let Some(setup) = setup {
            setup.close().await;
        }
        Ok(())
    }
    pub(crate) async fn offers_stopped(&self) {
        match self.1.get() {
            Some(offers) => offers.stopped().await,
            None => std::future::pending().await,
        }
    }

    /// Releases every setup, including after a poisoned mount lock.
    pub async fn clear_all(&self) -> Result<(), MountError> {
        let (setups, result) = match self.0.lock() {
            Ok(mut held) => (std::mem::take(&mut *held), Ok(())),
            Err(error) => (
                std::mem::take(&mut *error.into_inner()),
                Err(MountError::Poisoned),
            ),
        };
        for setup in setups.into_values() {
            setup.close().await;
        }
        result
    }
}

impl WorkSetupHandler for MountedSetup {
    async fn request_offer(
        &self,
        request: hellas_rpc::pb::work::RequestOfferRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<hellas_rpc::pb::work::RequestOfferResponse>> + Send, WireStatus>
    {
        let offers = self.1.get().ok_or_else(|| {
            WireStatus::new(
                hellas_wire::WireCode::Unavailable,
                "paid offers unavailable",
            )
        })?;
        offers.request(request, context).await
    }

    async fn exchange_setup(
        &self,
        request: ExchangeSetupRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<ExchangeSetupResponse>> + Send, WireStatus> {
        let setup_id = <[u8; 32]>::try_from(request.setup_id.as_slice())
            .map(SetupId::from_bytes)
            .map_err(|_| {
                WireStatus::new(
                    hellas_wire::WireCode::InvalidArgument,
                    "invalid setup setup",
                )
            })?;
        match self.service(&context, setup_id)? {
            Some(service) => wt(service.exchange_setup(request, context)).await,
            None => wt(UnmountedWork.exchange_setup(request, context)).await,
        }
    }
}

impl WorkHandler for MountedWork {
    async fn agree_close(
        &self,
        request: hellas_rpc::pb::work::AgreeCloseRequest,
        context: hellas_wire::TransportContext,
    ) -> Result<
        impl Into<hellas_rpc::call::WithTrailer<hellas_rpc::pb::work::AgreeCloseResponse>> + Send,
        hellas_wire::WireStatus,
    > {
        match self.handler(&context, request.route.as_ref())? {
            Some(service) => wt(service.agree_close(request, context)).await,
            None => wt(UnmountedWork.agree_close(request, context)).await,
        }
    }

    async fn get_standing(
        &self,
        request: GetStandingRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<GetStandingResponse>> + Send, WireStatus> {
        self.handler(&context, request.route.as_ref())?;
        Ok(GetStandingResponse::refused(not_ready()))
    }

    async fn accept_work(
        &self,
        request: AcceptWorkRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<AcceptWorkResponse>> + Send, WireStatus> {
        match self.wait_handler(&context, request.route.as_ref()).await? {
            Some(service) => wt(service.accept_work(request, context)).await,
            None => wt(UnmountedWork.accept_work(request, context)).await,
        }
    }

    async fn stream_result(
        &self,
        request: StreamResultRequest,
        context: TransportContext,
    ) -> Result<hellas_channel::work::PaidResultStream, WireStatus> {
        match self.handler(&context, request.route.as_ref())? {
            Some(service) => service.stream_result(request, context).await,
            None => UnmountedWork.stream_result(request, context).await,
        }
    }
    async fn cancel_work(
        &self,
        request: hellas_rpc::pb::work::CancelWorkRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<hellas_rpc::pb::work::CancelWorkResponse>> + Send, WireStatus>
    {
        match self.handler(&context, request.route.as_ref())? {
            Some(service) => wt(service.cancel_work(request, context)).await,
            None => wt(UnmountedWork.cancel_work(request, context)).await,
        }
    }
    async fn admit_certificate(
        &self,
        request: AdmitCertificateRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<AdmitCertificateResponse>> + Send, WireStatus> {
        match self.handler(&context, request.route.as_ref())? {
            Some(service) => wt(service.admit_certificate(request, context)).await,
            None => wt(UnmountedWork.admit_certificate(request, context)).await,
        }
    }
}

/// A journal transitions from setup to channel when `advance_setup` returns its
/// mounted store. The store is transferred without reopening its exclusive file.
enum Driven {
    /// The journal is driven behind the setup service that answers for
    /// it. The policy is retained beside the service: it is the provider
    /// authority from which the full channel descriptor is rebuilt after
    /// the setup reveals its actual terms.
    Setup {
        /// The endpoint this journal is both driven and served behind.
        service: SetupService,
        /// Boxed to keep the other enum variants small.
        policy: Box<ProviderChannelPolicy>,
    },
    /// The channel this setup mounted, including the recovery authority
    /// needed to finish a job accepted before a process restart.
    Channel(Box<DrivenChannel>),
    /// The setup ended without a funded channel.
    Done,
}

/// A driven channel recovers accepted jobs even without a peer route.
/// Live acceptance and recovery use the same journaled running marker.
struct DrivenChannel {
    service: WorkService,
    mounted: bool,
    descriptor: Option<WorkChannelDescriptor>,
    driver: Option<AcceptedWorkDriver>,
    /// The operator, or a disabled paid policy, asked this provider to close.
    close_requested: bool,
}

impl DrivenChannel {
    /// Renews admission from the read the close drive just applied.
    async fn refresh(&self, snapshot: &WorkChannelSnapshot) -> Result<(), PaidProviderError> {
        let descriptor = self
            .descriptor
            .as_ref()
            .ok_or(PaidProviderError::NoDescriptor)?;
        if snapshot.query().edge != descriptor.channel().edge() {
            return Err(PaidProviderError::WrongSnapshot);
        }
        let ready = match descriptor.check_ready(&snapshot.observed_channel()) {
            Ok(ready) => ready,
            Err(error) => {
                self.service
                    .observe_unavailable(snapshot.block().height)
                    .await?;
                return Err(error.into());
            }
        };
        self.service.observe_ready(ready).await?;
        Ok(())
    }

    /// Resumes every accepted job after a fresh readiness check. Overlapping
    /// accepted executions are each dispatched; the durable `JobRunning`
    /// record admits one invocation per job even when a live request races
    /// this clock tick.
    async fn resume_accepted(&self) -> Result<bool, PaidProviderError> {
        let work_ids = self.service.accepted_work_ids().await?;
        if work_ids.is_empty() {
            return Ok(false);
        }
        let driver = self.driver.as_ref().ok_or(PaidProviderError::NoBackend)?;
        let ready = self.service.readiness().await?;
        for work_id in work_ids {
            driver.spawn(self.service.clone(), ready.clone(), work_id, None);
        }
        Ok(true)
    }
}

/// One step of a mounted channel from one certified read of it: the close
/// drive, then admission, then any accepted job left to resume.
///
/// Returns whether the chain answered, and whether the channel has
/// something on chain in flight — a live contest, or a transaction it just
/// submitted — that the next read should come soon for.
async fn drive_channel<T: TxSink + Sync>(
    channel: &DrivenChannel,
    snapshot: &WorkChannelSnapshot,
    sink: &T,
    setup: &str,
) -> (bool, bool) {
    let busy = match advance_paid_work_clock(&channel.service, snapshot, sink).await {
        Ok(progress) => {
            debug!(setup, close = ?progress, "the channel advanced");
            !matches!(progress, CloseProgress::Nothing | CloseProgress::Settled)
        }
        Err(error) => {
            let _ = channel.service.suspend().await;
            warn!(setup, %error, "this channel's close did not advance");
            return (
                !matches!(error, hellas_channel::work_close::CatchUpError::Source(_)),
                false,
            );
        }
    };
    let busy =
        busy || (channel.close_requested && start_close(channel, snapshot, sink, setup).await);
    if let Err(error) = channel.refresh(snapshot).await {
        let _ = channel.service.suspend().await;
        debug!(setup, %error, "channel observation did not renew admission");
    } else if let Err(error) = channel.resume_accepted().await {
        warn!(setup, %error, "an accepted paid job did not resume");
    }
    (true, busy)
}

/// Opens this provider's close of a live, uncontested channel before its
/// horizon, as the payer's close step does: the journal signs the Start, or
/// returns the one it holds while that can still be included, and the clock
/// resubmits a retained Start on later reads. Returns whether a Start is now
/// in flight.
async fn start_close<T: TxSink + Sync>(
    channel: &DrivenChannel,
    snapshot: &WorkChannelSnapshot,
    sink: &T,
    setup: &str,
) -> bool {
    let height = snapshot.block().height;
    let open = snapshot.edge().is_some()
        && snapshot.record().is_none()
        && channel
            .service
            .with_state(|state| {
                height < state.channel().payment_terms().horizon.get() && !state.signatures_frozen()
            })
            .await
            .unwrap_or(false);
    if !open {
        return false;
    }
    match channel.service.prepare_close().await {
        Ok(start) => match sink.submit(hellas_kernel::Tx::move_action(start)).await {
            Ok(_) => {
                info!(setup, "this provider started the channel's close");
                true
            }
            Err(error) => {
                warn!(setup, %error, "the channel's close start was not taken");
                false
            }
        },
        Err(hellas_channel::work_close::CloseError::Draining) => false,
        Err(error) => {
            warn!(setup, %error, "the channel's close could not start");
            false
        }
    }
}

/// One setup journal on a clock.
struct SetupClock {
    history: Option<hellas_chain::work_view::CloseHistory>,
    /// The validator a missing close history is being read from.
    history_source: Option<hellas_chain::client::RemoteLightClient>,
    /// The setup this journal stakes, so a log line names which one.
    setup_id: SetupId,
    /// The authenticated peer whose configured route names this setup.
    /// Together with `setup_id`, this is the journal's route identity;
    /// `None` keeps an unconfigured owned journal on its close clock
    /// without making it a fallback service.
    route_peer: Option<PeerId>,
    /// What is being driven for it.
    driven: Driven,
    /// The last step left a contest live or a transaction in flight.
    busy: bool,
}

/// What one tick of one journal asks the chain.
enum Asked {
    Setup(SetupQuery),
    Channel(WorkChannelQuery),
}

impl Asked {
    fn query(&self) -> WorkChannelQuery {
        match self {
            Self::Setup(query) => WorkChannelQuery {
                edge: query.edge,
                funding: query.funding.clone(),
            },
            Self::Channel(query) => query.clone(),
        }
    }
}

impl SetupClock {
    /// The read this journal needs next, or `None` while it waits on its
    /// counterparty or has ended.
    async fn asked(&self) -> Option<Asked> {
        match &self.driven {
            Driven::Setup { service, .. } => service.query().await.ok().flatten().map(Asked::Setup),
            // From the journal, not the admission descriptor: a channel its
            // policy no longer admits still owes its close.
            Driven::Channel(channel) => channel
                .service
                .with_state(|state| {
                    (!state.is_settled()).then(|| {
                        Asked::Channel(WorkChannelQuery {
                            edge: state.channel().edge(),
                            funding: Default::default(),
                        })
                    })
                })
                .await
                .ok()
                .flatten(),
            Driven::Done => None,
        }
    }

    /// Advances the journal from one certified read of it; returns false
    /// when the read or a submission failed, so the caller redials.
    async fn tick<T>(
        &mut self,
        asked: &Asked,
        snapshot: &WorkChannelSnapshot,
        sink: &T,
        config: &WorkRunnerConfig,
        work_mount: &MountedWork,
        setup_mount: &MountedSetup,
    ) -> bool
    where
        T: TxSink + Sync,
    {
        let setup = hex::encode(self.setup_id.to_bytes());
        match (&mut self.driven, asked) {
            (Driven::Setup { service, policy }, Asked::Setup(query)) => {
                let Some(read) = snapshot.finalized_setup(query) else {
                    return false;
                };
                let policy = policy.clone();
                match service
                    .advance_setup(&read, sink, config.context.current())
                    .await
                {
                    Ok(SetupAdvance {
                        progress,
                        mounted: Some(store),
                    }) => {
                        let origin = match progress {
                            SetupProgress::Complete(origin) => origin,
                            _ => {
                                warn!(setup, "mounted channel has no verified setup origin");
                                return true;
                            }
                        };
                        if let Err(error) = self
                            .take_mount(store, config, &policy, work_mount, origin)
                            .await
                        {
                            warn!(setup, %error, "the mounted channel could not be bound");
                            return true;
                        }
                        // Service close duties at the mounted cursor. New work
                        // waits for a certified advance beyond this height.
                        let answered = match &self.driven {
                            Driven::Channel(channel) => {
                                let (answered, busy) =
                                    drive_channel(channel, snapshot, sink, &setup).await;
                                self.busy = busy;
                                answered
                            }
                            _ => true,
                        };
                        if let Some(peer) = self.route_peer
                            && let Err(error) = setup_mount.clear(peer, self.setup_id).await
                        {
                            warn!(%error, "setup could not be unmounted");
                        }
                        answered
                    }
                    Ok(SetupAdvance { progress, .. }) => {
                        if matches!(
                            progress,
                            SetupProgress::Aborted(_) | SetupProgress::Faulted(_)
                        ) {
                            warn!(
                                setup,
                                ?progress,
                                "this setup ended with no channel to drive"
                            );
                            self.driven = Driven::Done;
                        } else {
                            debug!(setup, ?progress, "the setup advanced");
                        }
                        true
                    }
                    Err(error) => {
                        warn!(setup, %error, "this setup did not advance");
                        !matches!(error, SetupDriveError::Source(_))
                    }
                }
            }
            (Driven::Channel(channel), Asked::Channel(_)) => {
                let (answered, busy) = drive_channel(channel, snapshot, sink, &setup).await;
                self.busy = busy;
                answered
            }
            // The journal moved on between asking and answering; the next
            // tick asks again.
            _ => true,
        }
    }

    async fn retire_if_ended(
        &mut self,
        work_mount: &MountedWork,
        setup_mount: &MountedSetup,
        registry: &OfferRegistry,
    ) {
        if let Driven::Channel(channel) = &self.driven
            && let Ok(Some(id)) = channel
                .service
                .with_state(|state| state.is_settled().then(|| state.channel().id()))
                .await
        {
            if channel.mounted {
                work_mount
                    .mounted
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
            }
            if let Err(error) = channel.service.close().await {
                warn!(%error, "settled channel could not be closed");
            }
            self.driven = Driven::Done;
        }
        if matches!(self.driven, Driven::Done) {
            registry.lock().await.remove(&self.setup_id);
            if let Some(peer) = self.route_peer
                && let Err(error) = setup_mount.clear(peer, self.setup_id).await
            {
                warn!(%error, "ended setup could not be unmounted");
            }
        }
    }

    /// Transfers the mounted store returned by setup, preserving its exclusive lock.
    async fn take_mount(
        &mut self,
        store: ChannelStore,
        config: &WorkRunnerConfig,
        policy: &ProviderChannelPolicy,
        mount: &MountedWork,
        origin: hellas_channel::work_store::SetupOrigin,
    ) -> Result<(), PaidProviderError> {
        let setup = hex::encode(self.setup_id.to_bytes());
        // Rebuild the descriptor from the retained policy and signed payment terms.
        let descriptor = {
            let channel = store.state().channel();
            match policy.admit(channel.edge(), *channel.payment_terms()) {
                Ok(descriptor) => Some(descriptor),
                Err(error) => {
                    warn!(setup, %error, "the mounted channel no longer satisfies its admission policy");
                    None
                }
            }
        };
        debug!(
            setup,
            height = origin.height,
            "the channel journal starts at its first sighting"
        );
        let service = WorkService::close_only(
            config.context.child("paid_channel"),
            CloseEndpoint::new(store, config.settlement_key.clone())?,
        );
        service.require_observer().await?;
        let mounted = match self.route_peer {
            Some(peer) => match mount.mount(peer, &service).await {
                Ok(()) => true,
                Err(error) => {
                    warn!(setup, %error, "driving channel without its peer route");
                    false
                }
            },
            None => false,
        };
        self.driven = Driven::Channel(Box::new(DrivenChannel {
            service,
            mounted,
            descriptor,
            driver: mount.driver.clone(),
            close_requested: false,
        }));
        Ok(())
    }
}

type OfferRegistry = Arc<tokio::sync::Mutex<BTreeMap<SetupId, SetupService>>>;

/// The clock, over every paid-work journal this node owns.
pub struct WorkRunner {
    health: hellas_channel::work::SourceHealth,
    /// Every validator a missing close history may be asked of; `None` for
    /// a clock that has only the source it is handed.
    validators: Option<crate::work_config::WorkConfig>,
    /// The owner's paid policy; disabling it closes every channel.
    authority: Option<hellas_authority::node::NodeCoordinator>,
    close_requests: tokio::sync::mpsc::UnboundedReceiver<CloseRequest>,
    config: WorkRunnerConfig,
    adopt: tokio::sync::mpsc::Receiver<SetupClock>,
    sender: tokio::sync::mpsc::Sender<SetupClock>,
    registry: OfferRegistry,
    clocks: Vec<SetupClock>,
    work_mount: MountedWork,
    setup_mount: MountedSetup,
}

impl WorkRunner {
    pub fn journal_count(&self) -> usize {
        self.clocks.len()
    }
    pub fn channel_count(&self) -> usize {
        self.clocks
            .iter()
            .filter(|c| matches!(c.driven, Driven::Channel(_)))
            .count()
    }
}

impl WorkRunner {
    /// Discovers provider journals and mounts configured routes. Unrouted journals
    /// are still driven through close. Unreadable or unbound journals fail
    /// startup before content recovery can permit collection.
    pub async fn discover(
        config: WorkRunnerConfig,
        work_mount: MountedWork,
        setup_mount: MountedSetup,
    ) -> Result<Self, PaidProviderError> {
        if let Some(content) = &setup_mount.2 {
            crate::chain_home::bind_provider_content(&config.chain, content)?;
        }
        let found = discover_setups(&config.journal_root(), config.network())
            .await
            .map_err(|source| PaidProviderError::Discover {
                path: config.journal_root().into_path_buf(),
                source,
            })?;
        if !found.unidentified.is_empty() {
            return Err(PaidProviderError::InvalidOffer);
        }
        let journal_root = config.journal_root();
        // Every initialized channel must be claimed before the global disk
        // recovery barrier can permit collection or new reservations.
        use hellas_channel::work_store::journal::{Journal, JournalKind};
        let mut unmatched = BTreeMap::new();
        for stem in Journal::stems(&journal_root)
            .map_err(hellas_channel::work_store::WorkStoreError::from)?
        {
            if !stem.starts_with("channel-") {
                continue;
            }
            let (identity, replay) = Journal::inspect(&journal_root, &stem)
                .await
                .map_err(hellas_channel::work_store::WorkStoreError::from)?;
            if identity.kind != JournalKind::Channel
                || stem != format!("channel-{}", hex::encode(identity.key))
            {
                return Err(PaidProviderError::UnmatchedChannel {
                    path: Journal::path(&journal_root, &stem),
                });
            }
            if replay.checkpoint.is_some() || !replay.records.is_empty() {
                unmatched.insert(identity.key, Journal::path(&journal_root, &stem));
            }
        }
        let mut clocks = Vec::new();
        let mut registry = BTreeMap::new();
        for setup in found
            .setups
            .into_iter()
            .filter(|s| s.side == hellas_kernel::Side::B)
        {
            let mut store = SetupStore::open(
                &config.journal_root(),
                config.network(),
                setup.setup_id,
                hellas_kernel::Side::B,
                &Secp256k1Verifier::new(),
            )
            .await?;
            if matches!(
                store.state().end(),
                Some(SetupEnd::Aborted(_) | SetupEnd::Faulted(_))
            ) {
                store.close().await;
                continue;
            }
            let mut recovered = match (
                store.state().origin(),
                store.state().close_descriptor(),
                &setup_mount.2,
            ) {
                (Some(origin), Some(descriptor), Some(content)) => Box::pin(ChannelStore::recover(
                    &journal_root,
                    descriptor.channel().clone(),
                    hellas_kernel::Side::B,
                    content.clone(),
                    &Secp256k1Verifier::new(),
                ))
                .await?
                .map(|store| (store, origin)),
                _ => None,
            };
            if let Some((channel, _)) = &mut recovered {
                unmatched.remove(&ChannelStore::journal_key(channel.state().channel()));
                if channel.state().is_settled() {
                    channel.close().await?;
                    store.close().await;
                    continue;
                }
            }
            let (mut clock, service, policy) = Self::adopt_setup(&config, store, &setup_mount)?;
            registry.insert(setup.setup_id, service);
            if let Some((store, origin)) = recovered {
                clock
                    .take_mount(store, &config, &policy, &work_mount, origin)
                    .await?;
                if let Some(peer) = clock.route_peer {
                    setup_mount.clear(peer, clock.setup_id).await?;
                }
            }
            clocks.push(clock);
        }
        if let Some((_, path)) = unmatched.into_iter().next() {
            return Err(PaidProviderError::UnmatchedChannel { path });
        }
        work_mount
            .setups
            .set(setup_mount.clone())
            .map_err(|_| MountError::Poisoned)?;
        let (sender, adopt) = tokio::sync::mpsc::channel(16);
        Ok(Self {
            health: Default::default(),
            validators: None,
            authority: None,
            close_requests: work_mount.close.attach(),
            clocks,
            work_mount,
            setup_mount,
            config,
            sender,
            adopt,
            registry: Arc::new(tokio::sync::Mutex::new(registry)),
        })
    }

    fn adopt_setup(
        config: &WorkRunnerConfig,
        mut store: SetupStore,
        setup_mount: &MountedSetup,
    ) -> Result<(SetupClock, SetupService, Box<ProviderChannelPolicy>), PaidProviderError> {
        let (peer, offer) = store
            .state()
            .offer()
            .ok_or(PaidProviderError::InvalidOffer)?;
        if offer
            .offer()
            .proposal
            .parties()
            .get(hellas_kernel::Side::B)
            .signer()
            != config.settlement_key.party_key()
        {
            return Err(PaidProviderError::InvalidOffer);
        }
        let peer = PeerId::from_bytes(*peer);
        let setup_id = offer.offer().proposal.setup_id();
        let policy = Box::new(offer.offer().policy.clone());
        if let Some(content) = &setup_mount.2 {
            store.set_content_store(content.clone());
        }
        let service = SetupService::new(SetupEndpoint::new(
            store,
            config.settlement_key.clone(),
            PaymentAdmission::Admits(policy.clone()),
        ));
        setup_mount.mount(peer, setup_id, &service)?;
        Ok((
            SetupClock {
                history: None,
                history_source: None,
                busy: false,
                setup_id,
                route_peer: Some(peer),
                driven: Driven::Setup {
                    service: service.clone(),
                    policy: policy.clone(),
                },
            },
            service,
            policy,
        ))
    }

    /// One poll: every journal's read in as few proof reads as the key
    /// limit allows, then one step of each journal from its own read.
    /// Returns false when the chain did not answer, or answered too old,
    /// so the caller redials another validator.
    pub async fn tick<S>(&mut self, source: &S) -> bool
    where
        S: FinalizedWorkView + ChannelHistory + TxSink + Sync,
    {
        while let Ok(clock) = self.adopt.try_recv() {
            self.clocks.push(clock);
        }
        let mut asked = Vec::new();
        for (index, clock) in self.clocks.iter().enumerate() {
            if let Some(question) = clock.asked().await {
                asked.push((index, question));
            }
        }
        if asked.is_empty() {
            return true;
        }
        let queries = asked.iter().map(|(_, question)| question.query()).collect();
        // One deadline for the poll's read and every submission its steps
        // make: a source that answers neither in time has failed.
        let context = &*self.config.context;
        let polled = context.current();
        let answered_by = polled + OBSERVATION_MAX_AGE;
        let snapshots = tokio::select! {
            snapshots = source.work_channel_snapshots(queries) => match snapshots {
                Ok(snapshots) => snapshots,
                Err(error) => {
                    warn!(%error, "the channels' certified read failed");
                    return false;
                }
            },
            () = context.sleep_until(answered_by) => {
                warn!("the channels' certified read outlived its age bound");
                return false;
            }
        };
        let mut complete = snapshots.len() == asked.len();
        let tip = snapshots
            .iter()
            .flatten()
            .max_by_key(|s| s.block().height)
            .map(|s| (s.block().height, s.certified_at_ms()));
        let mut reads = asked.into_iter().zip(snapshots).peekable();
        let mut scheduled = Vec::new();
        // The poll's walks share one deadline: a busy channel resumes next poll.
        let walked_by = polled + OBSERVATION_SETUP_POLL;
        for (index, clock) in self.clocks.iter_mut().enumerate() {
            if !reads.peek().is_some_and(|((asked, _), _)| *asked == index) {
                continue;
            }
            let Some(((_, question), Some(snapshot))) = reads.next() else {
                complete = false;
                continue;
            };
            let sink = BoundedSink(source, context, answered_by);
            let config = &self.config;
            let work_mount = &self.work_mount;
            let setup_mount = &self.setup_mount;
            let validators = self.validators.as_ref();
            let registry = &self.registry;
            scheduled.push(async move {
                let mut snapshot = snapshot.into_inner();
                if snapshot.edge().is_none()
                    && let Driven::Channel(channel) = &clock.driven
                {
                    // Only this source contradicting the chain fails the
                    // poll. Anything else stops this channel alone.
                    let consumed = match channel
                        .service
                        .observe_absence(snapshot.query().edge, &snapshot.observed_channel())
                        .await
                    {
                        Ok(consumed) => consumed,
                        Err(error) => {
                            let _ = channel.service.suspend().await;
                            warn!(%error, "channel absence could not be recorded");
                            return true;
                        }
                    };
                    match crate::paid_client::recover_close(
                        &mut snapshot,
                        &consumed,
                        &mut clock.history,
                        source,
                        &mut clock.history_source,
                        validators,
                        context,
                        walked_by,
                    )
                    .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            clock.busy = true;
                            return true;
                        }
                        Err(error @ hellas_chain::work_view::CloseHistoryError::Inconsistent(_)) => {
                            warn!(%error, "the source contradicts the chain");
                            return false;
                        }
                        Err(error) => {
                            let _ = channel.service.suspend().await;
                            clock.busy = true;
                            warn!(%error, "channel close history unavailable");
                            return true;
                        }
                    }
                }
                let answered = clock
                    .tick(&question, &snapshot, &sink, config, work_mount, setup_mount)
                    .instrument(hellas_rpc::request_span!(target: "hellas_request", parent: None, "paid.channel.observe", hellas.channel.role = "provider"))
                    .await;
                clock.retire_if_ended(work_mount, setup_mount, registry).await;
                work_mount.mounted_changed.send_modify(|_| {});
                answered
            });
        }
        let answered = futures::future::join_all(scheduled)
            .await
            .into_iter()
            .all(|ok| ok);
        self.clocks
            .retain(|clock| !matches!(clock.driven, Driven::Done));
        let now = self.config.context.current();
        let advancing = tip.is_some_and(|(height, stamp)| self.health.record(height, stamp, now));
        complete && answered && advancing
    }

    /// Marks every channel to close once the owner has disabled the paid
    /// policy, and each one an operator named.
    async fn mark_closes(&mut self) {
        let disabled = match &self.authority {
            Some(authority) => matches!(
                authority.paid_policy().await,
                Ok(Some(policy)) if !policy.enabled
            ),
            None => false,
        };
        for clock in &mut self.clocks {
            if let Driven::Channel(channel) = &mut clock.driven {
                channel.close_requested |= disabled;
            }
        }
        while let Ok(request) = self.close_requests.try_recv() {
            self.answer_close(request).await;
        }
    }

    /// Marks the named channel to close, answering whether this clock drives it.
    async fn answer_close(&mut self, (id, reply): CloseRequest) {
        let mut found = false;
        for clock in &mut self.clocks {
            if let Driven::Channel(channel) = &mut clock.driven
                && channel
                    .service
                    .with_state(|state| state.channel().id() == id)
                    .await
                    .unwrap_or(false)
            {
                channel.close_requested = true;
                found = true;
            }
        }
        let _ = reply.send(found);
    }

    /// Suspends every channel's admission while no fresh read can arrive.
    async fn suspend_all(&self) {
        for clock in &self.clocks {
            if let Driven::Channel(channel) = &clock.driven {
                let _ = channel.service.suspend().await;
            }
        }
    }

    /// Drives every journal over whatever `dial` connects to, redialling
    /// when a poll fails.
    ///
    /// The shortest due channel interval determines the next shared poll.
    pub async fn run_over<S, D, F>(
        mut self,
        mut stop: oneshot::Receiver<()>,
        dial: D,
    ) -> Result<(), MountError>
    where
        S: FinalizedWorkView + ChannelHistory + TxSink + Sync,
        D: Fn(u64) -> F,
        F: core::future::Future<
                Output = Option<(S, Option<hellas_chain::client::FinalizedBlocks>)>,
            >,
    {
        let mut chain = None;
        loop {
            self.mark_closes().await;
            if self.clocks.is_empty() {
                tokio::select! {
                    biased;
                    _ = &mut stop => break,
                    Some(clock) = self.adopt.recv() => self.clocks.push(clock),
                    Some(request) = self.close_requests.recv() => self.answer_close(request).await,
                }
                continue;
            }
            let reconnecting = chain.is_none();
            if reconnecting {
                let mut cursor = 0;
                for clock in &self.clocks {
                    if let Driven::Channel(channel) = &clock.driven
                        && let Ok(height) = channel.service.with_state(|s| s.cursor().0).await
                    {
                        cursor = cursor.max(height);
                    }
                }
                let floor = self.health.reconnect_floor(cursor);
                chain = tokio::select! {
                    biased;
                    _ = &mut stop => break,
                    dialed = dial(floor) => dialed,
                };
            }
            if let Some((source, _)) = chain.as_ref()
                && !self.tick(source).await
            {
                self.suspend_all().await;
                chain = None;
            }
            // Losing the source also drops finalized notifications. Retry once
            // promptly so an in-flight close can still meet its deadline.
            let poll = if (!reconnecting && chain.is_none())
                || self
                    .clocks
                    .iter()
                    .any(|clock| clock.busy || matches!(clock.driven, Driven::Setup { .. }))
            {
                OBSERVATION_SETUP_POLL
            } else {
                OBSERVATION_POLL
            };
            let wait = self.config.context.sleep(poll);
            tokio::select! {
                biased;
                _ = &mut stop => break,
                Some(clock) = self.adopt.recv() => self.clocks.push(clock),
                Some(request) = self.close_requests.recv() => self.answer_close(request).await,
                Some(()) = async {
                    use futures::StreamExt;
                    self.clocks.iter().filter_map(|clock| match &clock.driven {
                        Driven::Channel(channel) => Some(channel.service.defense_requested()),
                        _ => None,
                    }).collect::<futures::stream::FuturesUnordered<_>>().next().await
                } => {},
                Ok(()) = async {
                    match chain.as_mut() {
                        Some((_, Some(blocks))) => blocks.next().await,
                        _ => std::future::pending().await,
                    }
                } => {},
                () = wait => {}
            }
        }
        self.adopt.close();
        while self.adopt.try_recv().is_ok() {}
        self.close_requests.close();
        let result = self.unmount_all().await;
        info!("the paid-work clock stopped, and its journals are closed");
        result
    }

    async fn unmount_all(&self) -> Result<(), MountError> {
        self.work_mount.stop_pending();
        let offers = match self.setup_mount.1.get() {
            Some(offers) => offers.shutdown().await,
            None => Ok(()),
        };
        let work = self.work_mount.clear_all().await;
        let setup = self.setup_mount.clear_all().await;
        offers.and(work).and(setup)
    }

    /// Binds the clock and the automatic offers to the configured chain.
    pub fn on_chain(
        mut self,
        chain: crate::work_config::WorkConfig,
        authority: hellas_authority::node::NodeCoordinator,
        provider: hellas_rpc::ProviderEnrollmentBundle,
        addresses: Vec<String>,
    ) -> ChainWorkRunner {
        self.validators = Some(chain.clone());
        self.authority = Some(authority.clone());
        let (settings, current) = tokio::sync::watch::channel(WorkSettings { chain, addresses });
        let chain = Arc::new(offers::OfferChain::new(
            current.clone(),
            self.config.context.child("offer_chain"),
        ));
        if self.work_mount.anchors.set(chain.clone()).is_err() {
            panic!("paid anchor source already installed");
        }
        self.setup_mount
            .1
            .set(AutomaticOffers::spawn(OfferAllocator {
                channels: self.work_mount.mounted.clone(),
                config: self.config.clone(),
                chain,
                authority,
                provider,
                settings: current,
                registry: self.registry.clone(),
                adopt: self.sender.clone(),
                mount: MountedSetup(
                    self.setup_mount.0.clone(),
                    Default::default(),
                    self.setup_mount.2.clone(),
                ),
            }))
            .unwrap_or_else(|_| panic!("offer service already installed"));
        ChainWorkRunner {
            runner: self,
            settings,
        }
    }
}

/// The chain a journal step submits to, until the deadline of the poll's read.
///
/// One loop drives every journal, so a submission the source never answers
/// would stall every channel's watcher behind it. A source that does not
/// answer before the poll's deadline is a failed source: the step reports it
/// and the loop redials.
struct BoundedSink<'a, S>(
    &'a S,
    &'a commonware_runtime::tokio::Context,
    std::time::SystemTime,
);

impl<S: TxSink + Sync> TxSink for BoundedSink<'_, S> {
    async fn submit(
        &self,
        tx: hellas_kernel::Tx,
    ) -> Result<hellas_rpc::SubmitTxOutcome, hellas_channel::work_close::BlockSourceError> {
        tokio::select! {
            outcome = self.0.submit(tx) => outcome,
            () = self.1.sleep_until(self.2) => Err(hellas_channel::work_close::BlockSourceError::new(
                "the chain did not take the transaction within the certified-age bound",
            )),
        }
    }
}

/// A provider clock bound to remote, proof-checked reads of its chain.
#[derive(Clone)]
struct WorkSettings {
    chain: crate::work_config::WorkConfig,
    addresses: Vec<String>,
}
pub struct ChainWorkRunner {
    runner: WorkRunner,
    settings: tokio::sync::watch::Sender<WorkSettings>,
}

impl ChainWorkRunner {
    /// Runs the clock until `stop`, dialling the next configured validator
    /// whenever a read fails or is too old to act on.
    pub async fn run(self, stop: oneshot::Receiver<()>) -> Result<(), MountError> {
        let config = Mutex::new(self.settings.borrow().chain.clone());
        let current = Mutex::new(self.settings.subscribe());
        let context = self.runner.config.context.clone();
        let context = &*context;
        self.runner
            .run_over(stop, |floor| {
                let config = match config.lock() {
                    Ok(mut config) => {
                        let mut current = current.lock().unwrap_or_else(|error| error.into_inner());
                        if current.has_changed().unwrap_or(false) {
                            *config = current.borrow_and_update().chain.clone();
                        }
                        config.chain.rotate_validators();
                        config.clone()
                    }
                    Err(error) => error.into_inner().clone(),
                };
                async move {
                    let deadline = context.current() + OBSERVATION_MAX_AGE;
                    match crate::client_chain::connect_at(&config, context, deadline, floor).await {
                        Ok(remote) => {
                            let blocks = remote.watch_finalized();
                            Some((WorkBlocks::new(remote), Some(blocks)))
                        }
                        Err(error) => {
                            warn!(%error, "no verified chain source answered");
                            None
                        }
                    }
                }
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{PaidFixture, accept_uploaded};
    use hellas_channel::work_store::JobPhase;
    use hellas_wire::WireCode;

    #[tokio::test]
    async fn stale_observation_keeps_the_original_proposal_waiting_for_finalized_progress() {
        use hellas_channel::model::work::{PrivateRecord as _, WorkAuthorization, work_id};
        use hellas_channel::work::ClientChannel as _;
        let fixture = PaidFixture::new();
        let service = fixture.provider().await;
        let mut client = fixture.client().await;
        let request = client
            .propose(
                &fixture.proposal(),
                &hellas_channel::test_support::channel::program_content().await,
                None,
            )
            .await
            .unwrap();
        let authorization = WorkAuthorization::decode(&request.authorization).unwrap();
        let id = work_id(fixture.ready.channel(), &authorization);
        service.observe_ready(fixture.ready.clone()).await.unwrap();
        service.suspend().await.unwrap();
        let (wire, _upload) =
            crate::test_support::upload_paid_input(&fixture, &service, &client, &request).await;
        let mounted = MountedWorkService {
            anchors: Default::default(),
            service: service.clone(),
            driver: None,
        };
        // A task, so a lock the endpoint hands it is always taken up; a future
        // polled once by hand would hold its place in the lock's queue.
        let acceptance = tokio::spawn({
            let (service, wire) = (service.clone(), wire.clone());
            async move {
                service
                    .accept_with_anchor(&wire, None, |candidate| async move {
                        hellas_channel::test_support::channel::certified(
                            candidate == hellas_channel::test_support::channel::anchor_at(1),
                        )
                    })
                    .await
                    .unwrap()
            }
        });
        tokio::task::yield_now().await;
        assert!(
            !acceptance.is_finished(),
            "stale observation must not abandon the signed proposal"
        );
        assert!(matches!(
            service.observe_ready(fixture.ready.clone()).await,
            Err(hellas_channel::work::EndpointError::ObservationStale)
        ));
        assert!(!acceptance.is_finished());
        assert_eq!(
            client
                .with_state(|state| state.job_by_id(id).unwrap().phase())
                .await
                .unwrap(),
            JobPhase::HalfSigned
        );
        let observed = fixture.observed(2, None);
        service
            .advance_close(&observed, &hellas_channel::test_support::channel::NullSink)
            .await
            .unwrap();
        service
            .observe_ready(fixture.descriptor.check_ready(&observed).unwrap())
            .await
            .unwrap();
        let response = acceptance.await.unwrap();
        assert_eq!(
            client
                .client()
                .await
                .unwrap()
                .accepted(&response)
                .await
                .unwrap(),
            id
        );
        assert_eq!(
            service
                .with_state(|state| state.jobs().count())
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            client
                .with_state(|state| state.proposal_nonce_high_water(hellas_kernel::Side::A))
                .await
                .unwrap(),
            authorization.proposal_nonce
        );
        service.suspend().await.unwrap();
        let duplicate = wt(mounted.accept_work(wire, TransportContext::default()))
            .await
            .unwrap()
            .response;
        assert_eq!(response, duplicate);
    }

    async fn paid_test_connection() -> (
        iroh::Endpoint,
        iroh::Endpoint,
        iroh::endpoint::Connection,
        iroh::endpoint::Connection,
    ) {
        use hellas_rpc::services::work::Work;
        use hellas_wire::ServiceMarker as _;
        use iroh::{Endpoint, EndpointAddr, TransportAddr, endpoint::presets};
        let server = Endpoint::builder(presets::Minimal)
            .alpns(vec![Work::ALPN.as_bytes().to_vec()])
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let caller = Endpoint::builder(presets::Minimal)
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let target = EndpointAddr::from_parts(
            server.id(),
            server.bound_sockets().into_iter().map(TransportAddr::Ip),
        );
        let (outgoing, incoming) =
            tokio::join!(caller.connect(target, Work::ALPN.as_bytes()), async {
                server
                    .accept()
                    .await
                    .unwrap()
                    .accept()
                    .unwrap()
                    .await
                    .unwrap()
            },);
        let outgoing = outgoing.unwrap();
        (caller, server, outgoing, incoming)
    }

    #[tokio::test]
    async fn bidirectional_upload_preserves_connection_denial() {
        use hellas_wire::{StreamTransport as _, iroh::IrohTransport};
        let (caller, server, outgoing, incoming) = paid_test_connection().await;
        let transport = IrohTransport::new(outgoing.clone());
        let server_transport = IrohTransport::new(incoming.clone());
        let mut upload = hellas_rpc::call::bidi_streaming::<
            IrohTransport,
            hellas_rpc::services::content::Upload,
        >(&transport, Default::default())
        .await
        .unwrap();
        let _inbound = server_transport.accept().await.unwrap().unwrap();
        let mut writing = Box::pin(async {
            for _ in 0..8 {
                upload
                    .send(hellas_rpc::pb::content::UploadRequest {
                        part: Some(hellas_rpc::pb::content::upload_request::Part::Chunk(
                            vec![7; 512 * 1024],
                        )),
                    })
                    .await?;
            }
            Ok::<_, WireStatus>(())
        });
        assert!(futures::poll!(&mut writing).is_pending());
        incoming.close(
            u32::from(WireCode::PermissionDenied.as_u8()).into(),
            b"revoked",
        );
        outgoing.closed().await;
        assert_eq!(writing.await.unwrap_err().code, WireCode::PermissionDenied);
        caller.close().await;
        server.close().await;
    }

    #[tokio::test]
    async fn disconnect_drops_waiting_paid_admission() {
        use hellas_rpc::services::work::AcceptWork;
        use hellas_wire::{MethodMarker as _, SendHalf as _, Stream as _, StreamTransport as _};
        use prost::Message as _;

        for disconnect_connection in [true, false] {
            let fixture = PaidFixture::new();
            let service = fixture.provider().await;
            let mut client = fixture.client().await;
            let request = client
                .propose(
                    &fixture.proposal(),
                    &hellas_channel::test_support::channel::program_content().await,
                    None,
                )
                .await
                .unwrap();
            service.observe_ready(fixture.ready.clone()).await.unwrap();
            service.suspend().await.unwrap();
            let mounted = MountedWorkService {
                anchors: Default::default(),
                service: service.clone(),
                driver: None,
            };
            let (caller, server, outgoing, incoming) = paid_test_connection().await;
            let transport = hellas_wire::iroh::IrohTransport::new(outgoing.clone());
            let (mut send, mut recv) = transport
                .open(AcceptWork::METHOD_ID, Default::default())
                .await
                .unwrap()
                .split();
            send.send_body(request.encode_to_vec().into())
                .await
                .unwrap();
            send.close_send(None).await.unwrap();
            let server_transport = hellas_wire::iroh::IrohTransport::new(incoming.clone());
            let inbound = server_transport.accept().await.unwrap().unwrap();
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            struct DropNotice(Arc<std::sync::atomic::AtomicBool>);
            impl Drop for DropNotice {
                fn drop(&mut self) {
                    self.0.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
            let (entered, waiting) = tokio::sync::oneshot::channel();
            let notice = DropNotice(dropped.clone());
            let mut dispatch = Box::pin(hellas_rpc::call::dispatch_unary_with_context::<
                hellas_wire::iroh::IrohTransport,
                AcceptWork,
                _,
                _,
                _,
            >(inbound, |request, context| async move {
                let _notice = notice;
                let mut admission = Box::pin(wt(mounted.accept_work(request, context)));
                assert!(futures::poll!(&mut admission).is_pending());
                entered.send(()).unwrap();
                admission.await
            }));
            tokio::select! {
                result = &mut dispatch => panic!("admission did not wait: {result:?}"),
                () = async { waiting.await.unwrap() } => {}
            }
            if disconnect_connection {
                outgoing.close(0u32.into(), b"caller disconnected");
                incoming.closed().await;
                assert!(
                    matches!(
                        futures::poll!(&mut dispatch),
                        std::task::Poll::Ready(Err(_))
                    ),
                    "the closed response stream must cancel waiting admission"
                );
            } else {
                hellas_wire::RecvHalf::reset(&mut recv, WireCode::Cancelled);
                assert!(dispatch.await.is_err());
                assert!(
                    outgoing.close_reason().is_none(),
                    "only this RPC was cancelled"
                );
            }
            assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
            assert_eq!(
                service
                    .with_state(|state| state.jobs().count())
                    .await
                    .unwrap(),
                0
            );
            caller.close().await;
            server.close().await;
        }
    }

    #[tokio::test]
    async fn waiting_proposals_end_on_denial_shutdown_or_expiry_without_acceptance() {
        for end in ["denied", "stopped", "quiesced", "closed", "expired"] {
            let fixture = PaidFixture::new();
            let service = fixture.provider().await;
            let mut client = fixture.client().await;
            let request = client
                .propose(
                    &fixture.proposal(),
                    &hellas_channel::test_support::channel::program_content().await,
                    None,
                )
                .await
                .unwrap();
            service.observe_ready(fixture.ready.clone()).await.unwrap();
            service.suspend().await.unwrap();
            let mounted = MountedWorkService {
                anchors: Default::default(),
                service: service.clone(),
                driver: None,
            };
            let mut waiting =
                Box::pin(wt(mounted.accept_work(request, TransportContext::default())));
            assert!(futures::poll!(&mut waiting).is_pending());
            match end {
                "denied" => service.observe_unavailable(2).await.unwrap(),
                "stopped" => service.stop().await.unwrap(),
                "quiesced" => service.quiesce().await.unwrap(),
                "closed" => service.close().await.unwrap(),
                "expired" => {
                    let deadline = client
                        .with_state(|state| {
                            let job = state.jobs().next().unwrap();
                            state
                                .channel()
                                .deadlines(job.authorization())
                                .unwrap()
                                .acceptance
                                .get()
                        })
                        .await
                        .unwrap();
                    let observed = fixture.observed(deadline + 1, None);
                    service
                        .advance_close(&observed, &hellas_channel::test_support::channel::NullSink)
                        .await
                        .unwrap();
                }
                _ => unreachable!(),
            }
            let response = waiting.await.unwrap().response;
            assert!(matches!(
                response.outcome,
                Some(hellas_rpc::pb::work::accept_work_response::Outcome::Refused(_))
            ));
            assert_eq!(
                service
                    .with_state(|state| state.jobs().count())
                    .await
                    .unwrap(),
                0
            );
        }
    }

    /// Every durable acceptance is dispatched after a restart, not only
    /// a lone one. The running gate is the duplicate-execution barrier;
    /// this asserts the clock reaches it for each job.
    #[tokio::test]
    async fn restart_dispatches_every_accepted_job() {
        let fixture = PaidFixture::new();
        let service = fixture.provider().await;
        use hellas_channel::work::ClientChannel as _;
        let mut client = fixture.client().await;
        let mut accepted = Vec::new();
        for _ in 0..2 {
            let request = client
                .propose(
                    &fixture.proposal(),
                    &hellas_channel::test_support::channel::program_content().await,
                    None,
                )
                .await
                .unwrap();
            let response = accept_uploaded(&fixture, &service, &client, &request).await;
            accepted.push(
                client
                    .client()
                    .await
                    .unwrap()
                    .accepted(&response)
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(
            service
                .with_state(|state| state
                    .jobs()
                    .filter(|job| job.phase() == JobPhase::Accepted)
                    .count())
                .await
                .unwrap(),
            2
        );

        let (seen, mut dispatched) = tokio::sync::mpsc::unbounded_channel();
        let driver = AcceptedWorkDriver {
            run: Arc::new(move |_service, _ready, work_id, _permit| {
                let seen = seen.clone();
                Box::pin(async move {
                    seen.send(work_id).unwrap();
                    Ok(RunOutcome::Running)
                })
            }),
            reserve: Arc::new(|_, _| panic!("recovery does not reserve new acceptance")),
            tasks: Default::default(),
        };
        let channel = DrivenChannel {
            service,
            mounted: false,
            descriptor: Some(fixture.descriptor.clone()),
            driver: Some(driver),
            close_requested: false,
        };
        assert!(channel.resume_accepted().await.unwrap());

        let mut reached = Vec::new();
        while reached.len() < accepted.len() {
            reached.push(
                dispatched
                    .recv()
                    .await
                    .expect("every accepted job is dispatched"),
            );
        }
        reached.sort();
        accepted.sort();
        assert_eq!(reached, accepted);
    }

    #[tokio::test]
    async fn poisoned_mounts_are_errors_and_shutdown_still_releases_channels() {
        use hellas_wire::{AuthLevel, PeerIdentity};
        let fixture = crate::test_support::PaidFixture::new();
        let service = fixture.provider().await;
        let channel = fixture.descriptor.channel().id();
        let peer = PeerId::from_bytes([1; 32]);
        let context = TransportContext {
            peer: Some(PeerIdentity(peer.into_bytes())),
            auth_level: AuthLevel::Vouched,
            ..TransportContext::default()
        };
        let mount = MountedWork::default();
        mount.mount(peer, &service).await.unwrap();
        // Cancellation while suspension waits must retain the registered channel.
        use hellas_channel::work_close::CloseChannel as _;
        let mut driver = service.drive().unwrap();
        let held = driver.store().await.unwrap();
        let mut clearing = Box::pin(mount.clear_all());
        assert!(futures::poll!(clearing.as_mut()).is_pending());
        drop(clearing);
        assert!(mount.service(&context, channel).unwrap().is_some());
        drop(held);
        drop(driver);
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = mount.mounted.lock().unwrap();
            panic!("inject a poisoned mount");
        }));
        assert!(poisoned.is_err());
        assert!(matches!(
            mount.service(&context, channel),
            Err(MountError::Poisoned)
        ));
        assert!(matches!(
            mount.mount(peer, &service).await,
            Err(MountError::Poisoned)
        ));
        assert!(matches!(mount.clear_all().await, Err(MountError::Poisoned)));
        assert!(match mount.mounted.lock() {
            Err(error) => error.into_inner().is_empty(),
            Ok(_) => panic!("lock remains poisoned"),
        });

        let setups = MountedSetup::default();
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = setups.0.lock().unwrap();
            panic!("inject a poisoned setup mount");
        }));
        assert!(poisoned.is_err());
        assert!(matches!(
            setups.service(&context, fixture.proposal.setup_id()),
            Err(MountError::Poisoned)
        ));
        assert!(matches!(
            setups.clear_all().await,
            Err(MountError::Poisoned)
        ));
    }
}
