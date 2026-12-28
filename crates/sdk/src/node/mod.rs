//! One native execution node and its resolved, typed targets.
//!
//! Embedded commands and the daemon host both own their identity, per-chain
//! client resources, outgoing endpoints and target resolution through [`Node`].
//! Resolving a target validates its inputs without opening paid state,
//! funding a channel or binding listeners.
use crate::client_owner::ClientOwner;
use crate::job::Job;
use crate::paid_client::{
    PaidClientError, PaidQuote, PaidWorkOptions, PayerChannels, SessionFundingOptions,
    bind_paid_endpoint,
};
use commonware_runtime::Supervisor as _;
use hellas_auth::ProducerSigningKey;
use hellas_auth::authority::{PrincipalId, ResourceId};
use hellas_authority::authenticator::Authenticator;
use hellas_authority::model::grant::records::{GrantPolicy, Offer};
use hellas_chain::chain_dir::ChainDir;
use hellas_chain::genesis::ChainProfile;
use hellas_channel::model::acceptance::TermsAcceptance;
pub use hellas_client::ProviderAddress;
use hellas_client::grant::{
    AccessOptions, GrantClientError, GrantSessionOptions, GrantTransport, select_access_bundle,
    select_access_file,
};
use hellas_kernel::Secp256k1Signer;
use hellas_private::StoreLocation;
use hellas_rpc::Assurance;
use hellas_rpc::protocol::invocation::InvocationPolicy;
use hellas_store::content::DiskStore;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

pub(crate) mod grant;
pub(crate) mod invoke;
mod operation;
pub(crate) mod operations;
pub(crate) mod paid;

pub use crate::execution::{
    Acceptance, Completed, ExecutionError, ExecutionFacts, ExecutionObservers, ExecutionResult,
    PaidReceipt, Payment, RequestStopped, Stop, Terminal, VerifiedExecution, stop_on, within,
};
pub use crate::paid_client::FinalizedChannelSettlement;
pub use crate::transact::{PurchaseError, TransactError};
pub use operation::{
    CancelOutcome, ChannelRef, Event, Operation, RunOptions, VerifiedPrefix, WorkId,
};
pub use operations::{OperationId, Ownership, PurchaseIntent, exclusive};

/// Opens the GPU runtime local backends execute on.
#[cfg(all(feature = "compute", not(test)))]
const OPEN_GPU: hellas_executor::catena::OpenGpu = hellas_executor::catena::Gpu::open;
/// Unit tests run daemon local backends on a fake device.
#[cfg(all(feature = "compute", test))]
const OPEN_GPU: hellas_executor::catena::OpenGpu = crate::test_support::open_gpu;

/// Errors surfaced by native node setup, resolution and execution.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Execution(#[from] Box<ExecutionError>),
    #[error(transparent)]
    Paid(#[from] Box<PaidClientError>),
    #[error(transparent)]
    Grant(#[from] Box<GrantClientError>),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Invalid(String),
    #[error("identity or binding mismatch: {0}")]
    Identity(String),
    /// This owner has no such operation on this network.
    #[error("unknown operation {0}")]
    Unknown(OperationId),
    #[error("operation {0} kept no result; resume it with the original job")]
    MissingInput(OperationId),
    #[error("the reader fell behind the operation's output; its result is unaffected")]
    Lagged,
    #[error("this handle already gave out the operation's outcome")]
    Consumed,
    #[error("no result has been taken from this operation yet")]
    Undelivered,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl Error {
    pub(crate) fn into_execution(self) -> ExecutionError {
        match self {
            Self::Execution(error) => *error,
            Self::Paid(error) => (*error).into(),
            Self::Grant(error) => (*error).into(),
            error => ExecutionError::Local(error.to_string()),
        }
    }
}

impl From<ExecutionError> for Error {
    fn from(error: ExecutionError) -> Self {
        Self::Execution(Box::new(error))
    }
}

impl From<PaidClientError> for Error {
    fn from(error: PaidClientError) -> Self {
        Self::Paid(Box::new(error))
    }
}

impl From<GrantClientError> for Error {
    fn from(error: GrantClientError) -> Self {
        Self::Grant(Box::new(error))
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Derive the daemon's distinct outgoing consumer transport key so outgoing
/// sessions never reuse the enrolled listener identity.
pub(crate) fn daemon_consumer_key(transport: &iroh::SecretKey) -> iroh::SecretKey {
    let key = hellas_auth::hash_tuple(
        "hellas.daemon.client-transport.v1",
        &[&transport.to_bytes()],
    );
    iroh::SecretKey::from_bytes(key.as_bytes())
}

#[derive(Clone)]
struct LoadedIdentity {
    transport: iroh::SecretKey,
    settlement: Secp256k1Signer,
    producer: Arc<ProducerSigningKey>,
}

enum IdentitySlot {
    /// Loaded or created lazily so read-only embedded nodes avoid touching disk.
    Lazy(OnceLock<LoadedIdentity>),
    Fixed(LoadedIdentity),
}

enum OwnerSlot {
    /// Embedded home principal, loaded/created lazily on first paid or grant use.
    LazyHome(OnceLock<hellas_kernel::SoftPasskey>),
    /// Daemon-provided owner authenticator; never falls back to creating a file key.
    Service(Option<Arc<dyn Authenticator>>),
}

#[derive(Clone)]
struct ClientResources {
    content: DiskStore,
    owner: Option<Arc<ClientOwner>>,
}

type ChainInitOutcome = std::result::Result<ClientResources, String>;

enum ChainSlot {
    Opening {
        rx: tokio::sync::watch::Receiver<Option<ChainInitOutcome>>,
        done: tokio::sync::watch::Receiver<bool>,
    },
    Ready(ClientResources),
}

struct FinishSignal(tokio::sync::watch::Sender<bool>);
impl Drop for FinishSignal {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

#[cfg(feature = "compute")]
type ExecutionBounds = (usize, usize, u64);

#[cfg(feature = "compute")]
fn normalized_execution_bounds(bounds: &crate::daemon_config::Execution) -> ExecutionBounds {
    (
        bounds
            .queue_capacity
            .unwrap_or(hellas_rpc::DEFAULT_EXECUTION_QUEUE_CAPACITY),
        bounds.session_programs.map_or(
            hellas_executor::DEFAULT_GPU_SESSION_PROGRAMS,
            std::num::NonZeroUsize::get,
        ),
        bounds.session_asset_bytes.map_or(
            hellas_executor::DEFAULT_GPU_SESSION_ASSET_BYTES,
            std::num::NonZeroU64::get,
        ),
    )
}

#[cfg(test)]
type TestClientOpenHook = Arc<dyn Fn() -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

/// Configuration for opening a [`Node`].
pub struct NodeConfig {
    home: StoreLocation,
    chain: ChainDir,
    context: commonware_runtime::tokio::Context,
    identity: IdentitySlot,
    owner: OwnerSlot,
    shared_consumer_endpoint: bool,
}

impl NodeConfig {
    /// Short-lived embedded node. Identity and principal keys stay lazy until needed,
    /// and the chain directory is validated without persisting files on disk.
    pub fn embedded(
        home: StoreLocation,
        chain: &ChainProfile,
        context: commonware_runtime::tokio::Context,
    ) -> Result<Self> {
        let chain = ChainDir::prepare(&home, chain)?;
        Ok(Self {
            home,
            chain,
            context,
            identity: IdentitySlot::Lazy(OnceLock::new()),
            owner: OwnerSlot::LazyHome(OnceLock::new()),
            shared_consumer_endpoint: false,
        })
    }

    /// Embedded node initialized from an already-loaded local identity and optional owner.
    pub fn from_identity(
        identity: &crate::identity::LocalIdentity,
        owner: Option<&hellas_kernel::SoftPasskey>,
        home: &StoreLocation,
        chain: &ChainProfile,
        context: commonware_runtime::tokio::Context,
    ) -> Result<Self> {
        let settlement = crate::identity::settlement_signer(identity)?;
        let chain = ChainDir::prepare(home, chain)?;
        let owner_slot = OnceLock::new();
        if let Some(passkey) = owner {
            let _ = owner_slot.set(passkey.clone());
        }
        Ok(Self {
            home: home.clone(),
            chain,
            context,
            identity: IdentitySlot::Fixed(LoadedIdentity {
                transport: identity.transport_key.clone(),
                settlement,
                producer: Arc::new(identity.node_key.clone()),
            }),
            owner: OwnerSlot::LazyHome(owner_slot),
            shared_consumer_endpoint: false,
        })
    }

    /// Service/daemon node using the daemon's derived consumer transport key and
    /// explicit owner authenticator (if configured).
    pub(crate) fn service(
        home: StoreLocation,
        chain: ChainDir,
        producer: Arc<ProducerSigningKey>,
        transport: &iroh::SecretKey,
        settlement: Secp256k1Signer,
        owner: Option<Arc<dyn Authenticator>>,
        context: commonware_runtime::tokio::Context,
    ) -> Self {
        Self {
            home,
            chain,
            context,
            identity: IdentitySlot::Fixed(LoadedIdentity {
                transport: daemon_consumer_key(transport),
                settlement,
                producer,
            }),
            owner: OwnerSlot::Service(owner),
            shared_consumer_endpoint: true,
        }
    }
}

/// Validated inputs for resolving a paid target without opening paid state.
#[derive(Clone)]
pub struct PaidTargetSpec {
    pub chain: ChainDir,
    /// Ephemeral per-command validator route overrides; never persisted to `profile.json`.
    pub validators: Vec<String>,
    pub provider: ProviderAddress,
    pub provider_addrs: Vec<SocketAddr>,
    pub assurance: Assurance,
    pub apple_policy: hellas_client::ApplePolicy,
    pub max_price: u64,
    pub acceptance: TermsAcceptance,
    pub timeout: Option<Duration>,
    pub evaluator: Option<String>,
    observed: bool,
    funding: SessionFundingOptions,
}

impl PaidTargetSpec {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain: ChainDir,
        provider: ProviderAddress,
        provider_addrs: Vec<SocketAddr>,
        assurance: Assurance,
        apple_policy: hellas_client::ApplePolicy,
        max_price: u64,
        acceptance: TermsAcceptance,
        timeout: Option<Duration>,
        evaluator: Option<String>,
    ) -> Self {
        Self {
            chain,
            validators: Vec::new(),
            provider,
            provider_addrs,
            assurance,
            apple_policy,
            max_price,
            acceptance,
            timeout,
            evaluator,
            observed: false,
            funding: Default::default(),
        }
    }

    /// Attach ephemeral runtime validator routes without mutating the durable chain profile.
    pub fn with_validators(mut self, validators: Vec<String>) -> Self {
        self.validators = validators;
        self
    }

    /// Hold any new channel this target funds to an application's approval.
    pub fn with_funding(mut self, funding: SessionFundingOptions) -> Self {
        self.funding = funding;
        self
    }

    pub(crate) fn observed(mut self) -> Self {
        self.observed = true;
        self
    }

    // Apply validator overrides only to the live options. The durable chain
    // used for publication and offline replay keeps its configured routes.
    pub(crate) fn work_config(&self) -> Result<crate::work_config::WorkConfig> {
        let runtime_chain = if self.validators.is_empty() {
            self.chain.clone()
        } else {
            self.chain
                .clone()
                .with_validators(self.validators.clone())
                .map_err(|error| Error::Invalid(error.to_string()))?
        };
        crate::work_config::WorkConfig::from_chain_dir(runtime_chain)
            .map_err(|error| Error::Invalid(error.to_string()))
    }

    pub(crate) fn work_options(
        &self,
        config: crate::work_config::WorkConfig,
        context: &commonware_runtime::tokio::Context,
        content: DiskStore,
    ) -> PaidWorkOptions {
        PaidWorkOptions {
            content,
            config,
            provider: self.provider,
            provider_addrs: self.provider_addrs.clone(),
            assurance: self.assurance,
            apple_policy: self.apple_policy.clone(),
            expected_price: self.max_price,
            acceptance: self.acceptance,
            timeout: self.timeout,
            context: Arc::new(context.child("paid_work")),
        }
    }
}

/// Placement inputs resolved by [`Node::resolve`].
pub enum TargetSpec {
    /// Single-offer access file (CLI and embedded client).
    Access {
        file: PathBuf,
        provider: Option<ProviderAddress>,
        assurance: Assurance,
        apple_policy: hellas_client::ApplePolicy,
        resource: Option<ResourceId>,
    },
    /// Validated access bundle (multi-offer daemon config or in-memory bundle).
    GrantBundle {
        bundle: Box<hellas_client::grant::access_bundle::AccessBundle>,
        provider: Option<ProviderAddress>,
        assurance: Assurance,
        apple_policy: hellas_client::ApplePolicy,
        resource: Option<ResourceId>,
        evaluator: Option<String>,
        control_timeout: Duration,
    },
    /// Paid provider target; resolved lazily without opening paid state or listeners.
    Paid(Box<PaidTargetSpec>),
    /// Locally hosted HTTP Fetch service.
    Fetch {
        configured: Box<crate::daemon_config::Backend>,
    },
    /// Local Compute backend using caller-supplied content store and GPU config.
    #[cfg(feature = "compute")]
    Local {
        content: DiskStore,
        gpu: hellas_executor::GpuConfig,
        timeout: Duration,
    },
    /// Shared daemon local Compute backend using execution bounds and executor pool.
    #[cfg(feature = "compute")]
    LocalCompute {
        content: DiskStore,
        evaluator: Option<String>,
        execution: Box<crate::daemon_config::Execution>,
        timeout: Duration,
    },
    /// Configured backend registered by name on this node.
    Named(String),
}

enum GrantSource {
    File(PathBuf),
    Bundle(Box<hellas_client::grant::access_bundle::AccessBundle>),
}

#[derive(Clone)]
enum NodeRef {
    Strong(Node),
    Weak(std::sync::Weak<NodeInner>),
}

impl NodeRef {
    fn upgrade(&self) -> Result<Node> {
        match self {
            Self::Strong(node) => Ok(node.clone()),
            Self::Weak(weak) => weak
                .upgrade()
                .map(Node)
                .ok_or_else(|| Error::Unavailable("node has been dropped".into())),
        }
    }
}

type ScopedPaidGates = std::sync::Mutex<
    BTreeMap<(PathBuf, iroh::EndpointId), std::sync::Weak<tokio::sync::Mutex<()>>>,
>;

enum NamedEntry {
    Ready(Box<Target>),
    Unavailable(String),
}

struct NodeInner {
    home: StoreLocation,
    chain: ChainDir,
    context: commonware_runtime::tokio::Context,
    identity: IdentitySlot,
    owner: OwnerSlot,
    shared_consumer_endpoint: bool,
    closing: std::sync::atomic::AtomicBool,
    lifecycle: Arc<tokio::sync::RwLock<bool>>,
    shutdown_cancel: hellas_channel::work::admission::Cancellation,
    shutdown_done: tokio::sync::OnceCell<()>,
    clients: tokio::sync::Mutex<BTreeMap<PathBuf, ChainSlot>>,
    scoped_paid_gates: ScopedPaidGates,
    grant_channels: Arc<std::sync::Mutex<grant::GrantChannels>>,
    observers: PayerChannels,
    paid_endpoint: tokio::sync::OnceCell<iroh::Endpoint>,
    grant_endpoint: tokio::sync::OnceCell<iroh::Endpoint>,
    named: RwLock<BTreeMap<String, NamedEntry>>,
    resolved: std::sync::Mutex<std::collections::HashMap<operation::Route, Target>>,
    #[cfg(feature = "compute")]
    local_content: tokio::sync::OnceCell<DiskStore>,
    #[cfg(feature = "compute")]
    executors:
        tokio::sync::Mutex<BTreeMap<String, (ExecutionBounds, hellas_executor::ExecutorHandle)>>,
    #[cfg(test)]
    test_client_open_hook: std::sync::Mutex<Option<TestClientOpenHook>>,
}

/// Native execution owner shared by embedded applications, CLI commands and daemons.
#[derive(Clone)]
pub struct Node(Arc<NodeInner>);

impl Node {
    /// Open a native node from `config`. Does not bind listeners or open paid state.
    pub async fn open(config: NodeConfig) -> Result<Self> {
        Self::open_sync(config)
    }

    pub(crate) fn open_sync(config: NodeConfig) -> Result<Self> {
        Ok(Self(Arc::new(NodeInner {
            home: config.home,
            chain: config.chain,
            context: config.context,
            identity: config.identity,
            owner: config.owner,
            shared_consumer_endpoint: config.shared_consumer_endpoint,
            closing: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(tokio::sync::RwLock::new(false)),
            shutdown_cancel: hellas_channel::work::admission::Cancellation::new(),
            shutdown_done: tokio::sync::OnceCell::new(),
            clients: Default::default(),
            scoped_paid_gates: Default::default(),
            grant_channels: Default::default(),
            observers: Default::default(),
            paid_endpoint: tokio::sync::OnceCell::new(),
            grant_endpoint: tokio::sync::OnceCell::new(),
            named: Default::default(),
            resolved: Default::default(),
            #[cfg(feature = "compute")]
            local_content: tokio::sync::OnceCell::new(),
            #[cfg(feature = "compute")]
            executors: Default::default(),
            #[cfg(test)]
            test_client_open_hook: Default::default(),
        })))
    }

    async fn ensure_open(&self) -> Result<tokio::sync::RwLockReadGuard<'_, bool>> {
        self.unless_closing(self.0.lifecycle.read()).await
    }

    pub(crate) async fn enter_open(&self) -> Result<tokio::sync::OwnedRwLockReadGuard<bool>> {
        self.unless_closing(self.0.lifecycle.clone().read_owned())
            .await
    }

    /// Shutdown wins over `lifecycle`, and is checked again once it is held.
    async fn unless_closing<G: std::ops::Deref<Target = bool>>(
        &self,
        lifecycle: impl Future<Output = G>,
    ) -> Result<G> {
        let closing = || self.0.closing.load(std::sync::atomic::Ordering::Acquire);
        if !closing() {
            let guard = tokio::select! {
                biased;
                () = self.0.shutdown_cancel.cancelled() => None,
                guard = lifecycle => Some(guard),
            };
            if let Some(guard) = guard.filter(|closed| !**closed && !closing()) {
                return Ok(guard);
            }
        }
        Err(Error::Unavailable("node is shutting down".into()))
    }

    pub(crate) fn shutdown_stop(&self) -> crate::execution::Stop {
        use futures::FutureExt as _;
        let cancel = self.0.shutdown_cancel.clone();
        async move { cancel.cancelled().await }.boxed().shared()
    }

    pub(crate) async fn shutdown_cancelled(&self) {
        self.0.shutdown_cancel.cancelled().await;
    }

    fn scoped_paid_gate(
        &self,
        chain: &ChainDir,
        provider: iroh::EndpointId,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let mut gates = self.0.scoped_paid_gates.lock().unwrap();
        gates.retain(|_, gate| gate.strong_count() > 0);
        let entry = gates
            .entry((chain.as_path().to_owned(), provider))
            .or_default();
        if let Some(gate) = entry.upgrade() {
            return gate;
        }
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        *entry = Arc::downgrade(&gate);
        gate
    }

    /// Persist a committed durable chain profile and refresh affected observers.
    pub(crate) fn publish_chain_profile(&self, chain: &ChainDir) -> Result<()> {
        chain.persist()?;
        self.0.observers.update_chain(chain);
        Ok(())
    }

    fn resolve_grant(
        &self,
        source: GrantSource,
        options: AccessOptions,
        evaluator: Option<String>,
    ) -> Result<Target> {
        let principal = self.principal()?;
        if let GrantSource::Bundle(bundle) = &source
            && bundle.subject != principal
        {
            return Err(Error::Identity(
                "access bundle is for another principal".into(),
            ));
        }
        let signer = self.producer()?.clone();
        let home = &self.0.home;
        let context = self.context().child("grant_work");
        let selected = match source {
            GrantSource::File(file) => {
                select_access_file(&file, principal, signer, home, options, context)?
            }
            GrantSource::Bundle(bundle) => {
                select_access_bundle(*bundle, signer, home, options, context)?
            }
        };
        let advertised = selected.policy.backend_evaluator.as_ref();
        if let (Some(configured), Some(advertised)) = (&evaluator, advertised)
            && configured != advertised
        {
            return Err(Error::Invalid(
                "grant backend evaluator differs from the provider's advertised evaluator".into(),
            ));
        }
        let evaluator = evaluator.or_else(|| advertised.cloned());
        let channel = self.grant_channel(&selected.options);
        Ok(Target::Grant(GrantTarget {
            instance: rand::random(),
            node: Some(NodeRef::Strong(self.clone())),
            policy: Box::new(selected.policy),
            provider: selected.provider,
            options: Box::new(selected.options),
            transport: None,
            channel,
            scoped: true,
            evaluator,
        }))
    }

    /// Resolve `spec` for `job`. A local target cannot satisfy Apple
    /// requirements, so they are refused before a GPU is opened.
    pub async fn resolve_for(&self, spec: TargetSpec, job: &Job) -> Result<Target> {
        #[cfg(feature = "compute")]
        if matches!(
            spec,
            TargetSpec::Local { .. } | TargetSpec::LocalCompute { .. }
        ) {
            job.check_local_requirements()
                .map_err(ExecutionError::from)?;
        }
        #[cfg(not(feature = "compute"))]
        let _ = job;
        self.resolve(spec).await
    }

    /// Resolve `spec` into a checked, typed [`Target`] with an immutable instance ID.
    /// Does not fund a setup, open paid state or bind listeners.
    pub async fn resolve(&self, spec: TargetSpec) -> Result<Target> {
        let _open = self.ensure_open().await?;
        #[cfg(feature = "compute")]
        let compute = |backend, content, evaluator, timeout| {
            Target::Local(LocalTarget {
                instance: rand::random(),
                evaluator: Some(evaluator),
                kind: LocalKind::Compute {
                    execution: crate::execution::local::LocalExecution { backend, content },
                    timeout,
                },
            })
        };
        let target = match spec {
            TargetSpec::Access {
                file,
                provider,
                assurance,
                apple_policy,
                resource,
            } => self.resolve_grant(
                GrantSource::File(file),
                AccessOptions {
                    provider,
                    resource,
                    assurance,
                    apple_policy,
                    ..Default::default()
                },
                None,
            ),
            TargetSpec::GrantBundle {
                bundle,
                provider,
                assurance,
                apple_policy,
                resource,
                evaluator,
                control_timeout,
            } => self.resolve_grant(
                GrantSource::Bundle(bundle),
                AccessOptions {
                    provider,
                    resource,
                    assurance,
                    apple_policy,
                    control_timeout,
                },
                evaluator,
            ),
            TargetSpec::Paid(spec) => Ok(Target::Paid(self.resolve_paid(*spec)?)),
            TargetSpec::Fetch { configured } => {
                let signer = self.producer()?.clone();
                configured
                    .open_fetch(signer, self.0.context.child("fetch"))
                    .await
                    .map_err(|error| Error::Invalid(error.to_string()))
            }
            #[cfg(feature = "compute")]
            TargetSpec::Local {
                content,
                gpu,
                timeout,
            } => {
                let signer = self.producer()?.clone();
                let evaluator = gpu.gpu.evaluator();
                let backend = crate::execution::local::spawn(
                    signer,
                    gpu,
                    &Default::default(),
                    self.0.context.child("executor"),
                )
                .await;
                match backend {
                    Ok(backend) => Ok(compute(backend, content, evaluator, timeout)),
                    Err(error) => {
                        content.close().await;
                        Err(Error::Invalid(error.to_string()))
                    }
                }
            }
            #[cfg(feature = "compute")]
            TargetSpec::LocalCompute {
                content,
                evaluator,
                execution,
                timeout,
            } => {
                let signer = self.producer()?.clone();
                let gpu = hellas_executor::catena::Gpu::select(OPEN_GPU, evaluator.as_deref())
                    .map_err(|error| Error::Invalid(error.to_string()))?;
                let evaluator = gpu.evaluator();
                let normalized = normalized_execution_bounds(&execution);
                let mut executors = self.0.executors.lock().await;
                let backend = if let Some((existing_bounds, backend)) = executors.get(&evaluator) {
                    if *existing_bounds != normalized {
                        return Err(Error::Invalid(format!(
                            "local compute executor for `{evaluator}` already opened with conflicting execution bounds"
                        )));
                    }
                    backend.clone()
                } else {
                    let backend = crate::execution::local::spawn(
                        signer,
                        hellas_executor::GpuConfig::new(gpu),
                        &execution,
                        self.0.context.child("executor"),
                    )
                    .await
                    .map_err(|error| Error::Invalid(error.to_string()))?;
                    executors.insert(evaluator.clone(), (normalized, backend.clone()));
                    backend
                };
                drop(executors);
                Ok(compute(backend, content, evaluator, timeout))
            }
            TargetSpec::Named(name) => {
                let named = self.0.named.read().unwrap();
                match named.get(&name) {
                    Some(NamedEntry::Ready(target)) => target.upgrade_from_registry(),
                    Some(NamedEntry::Unavailable(reason)) => {
                        Err(Error::Unavailable(reason.clone()))
                    }
                    None => Err(Error::Unavailable(format!("unknown target `{name}`"))),
                }
            }
        }?;
        self.remember(&target);
        Ok(target)
    }

    fn resolve_paid(&self, spec: PaidTargetSpec) -> Result<PaidTarget> {
        if spec.max_price == 0 {
            return Err(Error::Invalid(
                "paid execution requires --pay MAX; select --access for grant work".into(),
            ));
        }
        // Validate the chain config (including any ephemeral validator overrides)
        // in memory without persisting files or opening stores.
        let config = spec.work_config()?;
        let scoped_gate = self.scoped_paid_gate(&spec.chain, spec.provider.node);
        Ok(PaidTarget {
            instance: rand::random(),
            state: PaidTargetState::Lazy(Box::new(LazyPaidTarget {
                node: NodeRef::Strong(self.clone()),
                spec,
                config,
                policy: None,
                scoped_gate,
            })),
        })
    }

    /// Transition to closing, cancel and wait for in-flight initializers, join
    /// per-chain initialization workers, and close all owned stores, observers,
    /// executors and outgoing endpoints. Concurrent callers share completion.
    pub async fn shutdown(&self) -> Result<()> {
        self.0
            .closing
            .store(true, std::sync::atomic::Ordering::Release);
        self.0.shutdown_cancel.cancel();
        self.0
            .shutdown_done
            .get_or_init(|| async {
                let mut closed = self.0.lifecycle.write().await;
                *closed = true;
                self.0.named.write().unwrap().clear();
                self.0.observers.shutdown().await;
                let grant_channels: Vec<_> = {
                    let channels = self.0.grant_channels.lock().unwrap();
                    channels
                        .iter()
                        .filter_map(|(key, weak)| weak.upgrade().map(|ch| (key.clone(), ch)))
                        .collect()
                };
                for (key, channel) in grant_channels {
                    channel
                        .retired
                        .store(true, std::sync::atomic::Ordering::Release);
                    channel.drain_cleanup().await;
                    let _ = channel.close_if_idle().await;
                    self.0.grant_channels.lock().unwrap().remove(&key);
                }
                self.0.grant_channels.lock().unwrap().clear();
                #[cfg(feature = "compute")]
                {
                    let _ = std::mem::take(&mut *self.0.executors.lock().await);
                    if let Some(content) = self.0.local_content.get() {
                        content.close().await;
                    }
                }
                loop {
                    enum NextClient {
                        Wait(PathBuf, tokio::sync::watch::Receiver<bool>),
                        Close(PathBuf, ClientResources),
                        Done,
                    }
                    let next = {
                        let clients = self.0.clients.lock().await;
                        if let Some((path, ChainSlot::Opening { done, .. })) = clients
                            .iter()
                            .find(|(_, slot)| matches!(slot, ChainSlot::Opening { .. }))
                        {
                            NextClient::Wait(path.clone(), done.clone())
                        } else if let Some((path, ChainSlot::Ready(resources))) =
                            clients.iter().next()
                        {
                            NextClient::Close(path.clone(), resources.clone())
                        } else {
                            NextClient::Done
                        }
                    };
                    match next {
                        NextClient::Wait(path, mut done) => {
                            let _ = done.wait_for(|&finished| finished).await;
                            let mut clients = self.0.clients.lock().await;
                            if matches!(
                                clients.get(&path),
                                Some(ChainSlot::Opening { done, .. }) if *done.borrow()
                            ) {
                                clients.remove(&path);
                            }
                        }
                        NextClient::Close(path, resources) => {
                            resources.content.close().await;
                            drop(resources.owner);
                            self.0.clients.lock().await.remove(&path);
                        }
                        NextClient::Done => break,
                    }
                }
                for endpoint in [self.0.paid_endpoint.get(), self.0.grant_endpoint.get()]
                    .into_iter()
                    .flatten()
                {
                    endpoint.close().await;
                }
                drop(closed);
            })
            .await;
        Ok(())
    }

    /// Register a configured backend (or its unavailability diagnostic) under `name`.
    /// Weakly references this node so dropping external handles never leaks a cycle.
    pub fn register_named(
        &self,
        name: impl Into<String>,
        entry: std::result::Result<Target, String>,
    ) {
        let mut named = self.0.named.write().unwrap();
        if self.0.closing.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let value = match entry {
            Ok(target) => NamedEntry::Ready(Box::new(target.downgrade_for_registry())),
            Err(reason) => NamedEntry::Unavailable(reason),
        };
        named.insert(name.into(), value);
    }

    pub(crate) fn chain(&self) -> &ChainDir {
        &self.0.chain
    }

    pub(crate) fn context(&self) -> &commonware_runtime::tokio::Context {
        &self.0.context
    }

    fn identity(&self) -> Result<&LoadedIdentity> {
        match &self.0.identity {
            IdentitySlot::Fixed(loaded) => Ok(loaded),
            IdentitySlot::Lazy(slot) => {
                if let Some(loaded) = slot.get() {
                    return Ok(loaded);
                }
                let local = crate::identity::load_or_create(&self.0.home.join("identity"))?;
                let settlement = crate::identity::settlement_signer(&local)?;
                Ok(slot.get_or_init(|| LoadedIdentity {
                    transport: local.transport_key,
                    settlement,
                    producer: Arc::new(local.node_key),
                }))
            }
        }
    }

    pub(crate) fn producer(&self) -> Result<&Arc<ProducerSigningKey>> {
        Ok(&self.identity()?.producer)
    }

    pub(crate) fn settlement_signer(&self) -> Result<&Secp256k1Signer> {
        Ok(&self.identity()?.settlement)
    }

    pub(crate) fn transport_key(&self) -> Result<&iroh::SecretKey> {
        Ok(&self.identity()?.transport)
    }

    /// Soft-passkey owner for embedded commands (created lazily on first use).
    pub(crate) fn soft_owner(&self) -> Result<&hellas_kernel::SoftPasskey> {
        match &self.0.owner {
            OwnerSlot::LazyHome(slot) => {
                if let Some(owner) = slot.get() {
                    return Ok(owner);
                }
                let owner = crate::identity::principal(&self.0.home)?;
                Ok(slot.get_or_init(|| owner))
            }
            OwnerSlot::Service(_) => Err(Error::Invalid(
                "service node does not expose a file-backed soft passkey".into(),
            )),
        }
    }

    pub(crate) fn owner_authenticator(&self) -> Result<Arc<dyn Authenticator>> {
        match &self.0.owner {
            OwnerSlot::LazyHome(_) => Ok(Arc::new(self.soft_owner()?.clone())),
            OwnerSlot::Service(Some(owner)) => Ok(owner.clone()),
            OwnerSlot::Service(None) => Err(Error::Invalid(
                "a consumer backend requires the owner identity".into(),
            )),
        }
    }

    pub(crate) fn principal(&self) -> Result<PrincipalId> {
        if matches!(self.0.owner, OwnerSlot::LazyHome(_)) {
            self.soft_owner()?;
        }
        self.existing_principal()
    }

    /// A lookup or replay cannot create a new principal for an existing catalog.
    pub(crate) fn existing_principal(&self) -> Result<PrincipalId> {
        let compressed = match &self.0.owner {
            OwnerSlot::LazyHome(slot) => match slot.get() {
                Some(owner) => owner.party_key().to_bytes(),
                None => crate::identity::existing_principal(&self.0.home)?
                    .party_key()
                    .to_bytes(),
            },
            OwnerSlot::Service(Some(owner)) => owner
                .public_key()
                .map_err(|error| Error::Invalid(error.to_string()))?
                .to_compressed(),
            OwnerSlot::Service(None) => {
                return Err(Error::Invalid(
                    "a consumer backend requires the owner identity".into(),
                ));
            }
        };
        Ok(
            PrincipalId::from_public_key(hellas_auth::PublicKey::P256(compressed))
                .map_err(anyhow::Error::from)?,
        )
    }

    pub(crate) fn grant_channels(&self) -> Arc<std::sync::Mutex<grant::GrantChannels>> {
        self.0.grant_channels.clone()
    }

    pub(crate) fn grant_channel(&self, options: &GrantSessionOptions) -> Arc<grant::GrantChannel> {
        let Some(key) = grant::GrantChannelKey::from_options(options) else {
            return Default::default();
        };
        let mut channels = self.0.grant_channels.lock().unwrap();
        channels.retain(|_, channel| channel.strong_count() > 0);
        let entry = channels.entry(key).or_default();
        if let Some(channel) = entry.upgrade() {
            return channel;
        }
        let channel = Arc::new(grant::GrantChannel::default());
        *entry = Arc::downgrade(&channel);
        channel
    }

    pub(crate) fn observers(&self) -> &PayerChannels {
        &self.0.observers
    }

    #[cfg(feature = "compute")]
    pub(crate) fn local_content(&self) -> &tokio::sync::OnceCell<DiskStore> {
        &self.0.local_content
    }

    pub(crate) async fn paid_endpoint(&self) -> Result<iroh::Endpoint> {
        let _open = self.ensure_open().await?;
        let key = self.transport_key()?.clone();
        Ok(self
            .0
            .paid_endpoint
            .get_or_try_init(|| bind_paid_endpoint(key))
            .await?
            .clone())
    }

    pub(crate) async fn grant_endpoint(&self) -> Result<iroh::Endpoint> {
        if self.0.shared_consumer_endpoint {
            return self.paid_endpoint().await;
        }
        let _open = self.ensure_open().await?;
        let key = self.transport_key()?.clone();
        Ok(self
            .0
            .grant_endpoint
            .get_or_try_init(|| async move {
                hellas_client::grant::bind_endpoint(key)
                    .await
                    .map_err(anyhow::Error::from)
            })
            .await?
            .clone())
    }

    pub(crate) fn consumer_endpoints(&self) -> Vec<iroh::Endpoint> {
        [self.0.paid_endpoint.get(), self.0.grant_endpoint.get()]
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    }

    /// Reuse or open per-chain client content and owner lock. The Node owns and
    /// joins each per-chain initialization worker so timing out a caller never
    /// detaches a `DiskStore` or `ClientOwner` opener holding writer locks.
    #[cfg(test)]
    pub(crate) async fn client_resources(
        &self,
        chain: &ChainDir,
    ) -> Result<(Arc<ClientOwner>, DiskStore)> {
        self.client_resources_within(chain, None).await
    }

    pub(crate) async fn client_resources_within(
        &self,
        chain: &ChainDir,
        deadline: Option<SystemTime>,
    ) -> Result<(Arc<ClientOwner>, DiskStore)> {
        crate::execution::check_deadline(self.context(), deadline)
            .map_err(|stopped| Error::from(ExecutionError::from(stopped)))?;
        let _open = crate::execution::within(self.context(), deadline, self.ensure_open())
            .await
            .map_err(|stopped| Error::from(ExecutionError::from(stopped)))??;
        loop {
            let mut rx = {
                let mut clients =
                    crate::execution::within(self.context(), deadline, self.0.clients.lock())
                        .await
                        .map_err(|stopped| Error::from(ExecutionError::from(stopped)))?;
                if self.0.closing.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(Error::Unavailable("node is shutting down".into()));
                }
                match clients.get(chain.as_path()) {
                    Some(ChainSlot::Ready(resources)) if resources.owner.is_some() => {
                        return Ok((
                            resources.owner.clone().expect("checked Some"),
                            resources.content.clone(),
                        ));
                    }
                    Some(ChainSlot::Opening { rx, .. }) => rx.clone(),
                    existing => {
                        let prior_content = match existing {
                            Some(ChainSlot::Ready(resources)) => Some(resources.content.clone()),
                            _ => None,
                        };
                        let (tx, rx) = tokio::sync::watch::channel(None);
                        let (done_tx, done_rx) = tokio::sync::watch::channel(false);
                        let node = self.clone();
                        let chain_owned = chain.clone();
                        let prior_for_task = prior_content.clone();
                        tokio::spawn(async move {
                            let _finished = FinishSignal(done_tx);
                            let outcome = open_chain_resources(
                                node.clone(),
                                chain_owned.clone(),
                                prior_for_task.clone(),
                            )
                            .await;
                            // Checked before waiting for the map and again once it is held.
                            let closing =
                                || node.0.closing.load(std::sync::atomic::Ordering::Acquire);
                            let mut clients = None;
                            if !closing() {
                                let map = node.0.clients.lock().await;
                                if !closing() {
                                    clients = Some(map);
                                }
                            }
                            let Some(mut clients) = clients else {
                                // The map is unlocked here. Close content and release
                                // ClientOwner BEFORE removing this Opening entry so
                                // shutdown waits for full cleanup.
                                match outcome {
                                    Ok(resources) => {
                                        resources.content.close().await;
                                        drop(resources.owner);
                                    }
                                    Err(_) => {
                                        if let Some(content) = prior_for_task {
                                            content.close().await;
                                        }
                                    }
                                }
                                let _ = tx.send(Some(Err("node is shutting down".into())));
                                node.0.clients.lock().await.remove(chain_owned.as_path());
                                return;
                            };
                            match outcome {
                                Ok(resources) => {
                                    clients.insert(
                                        chain_owned.as_path().to_owned(),
                                        ChainSlot::Ready(resources.clone()),
                                    );
                                    let _ = tx.send(Some(Ok(resources)));
                                }
                                Err(error) => {
                                    if let Some(content) = prior_for_task {
                                        clients.insert(
                                            chain_owned.as_path().to_owned(),
                                            ChainSlot::Ready(ClientResources {
                                                content,
                                                owner: None,
                                            }),
                                        );
                                    } else {
                                        clients.remove(chain_owned.as_path());
                                    }
                                    let _ = tx.send(Some(Err(error)));
                                }
                            }
                        });
                        clients.insert(
                            chain.as_path().to_owned(),
                            ChainSlot::Opening {
                                rx: rx.clone(),
                                done: done_rx,
                            },
                        );
                        rx
                    }
                }
            };
            let outcome = crate::execution::within(self.context(), deadline, async {
                tokio::select! {
                    () = self.0.shutdown_cancel.cancelled() => {
                        Err(Error::Unavailable("node is shutting down".into()))
                    }
                    waited = rx.wait_for(Option::is_some) => {
                        match waited {
                            Ok(guard) => match guard.as_ref().expect("wait_for matched Some") {
                                Ok(resources) => Ok(resources.clone()),
                                Err(error) => Err(Error::Unavailable(error.clone())),
                            },
                            Err(_) => Err(Error::Unavailable("node is shutting down".into())),
                        }
                    }
                }
            })
            .await
            .map_err(|stopped| Error::from(ExecutionError::from(stopped)))??;
            if let Some(owner) = outcome.owner {
                return Ok((owner, outcome.content));
            }
        }
    }

    /// Restore persisted payer channels for all chains under this node's home.
    pub(crate) async fn restore_payer_channels(
        &self,
        fallback_owner: Option<PrincipalId>,
    ) -> Result<()> {
        let mut clients = self.0.clients.lock().await;
        for chain in ChainDir::discover(&self.0.home)? {
            let client = chain.client();
            if !client.join("channels").try_exists()? && !client.join("owners").try_exists()? {
                continue;
            }
            let principal = match self.principal() {
                Ok(principal) => principal,
                Err(error) => fallback_owner.ok_or(error)?,
            };
            let mut books = Vec::new();
            let content = crate::chain_home::open_content(&chain, Some(&mut books))
                .await
                .map_err(anyhow::Error::from)?;
            let config = crate::work_config::WorkConfig::from_chain_dir(chain.clone())
                .map_err(|error| Error::Invalid(error.to_string()))?;
            let settlement = self.settlement_signer()?;
            if let Err(error) = self
                .0
                .observers
                .restore(
                    &self.0.context,
                    books,
                    &config,
                    &content,
                    principal,
                    settlement,
                )
                .await
            {
                content.close().await;
                return Err(error.into());
            }
            clients.insert(
                chain.as_path().to_owned(),
                ChainSlot::Ready(ClientResources {
                    content,
                    owner: None,
                }),
            );
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn has_bound_endpoints(&self) -> bool {
        self.0.paid_endpoint.get().is_some() || self.0.grant_endpoint.get().is_some()
    }

    #[cfg(test)]
    pub(crate) async fn has_open_client_resources(&self) -> bool {
        !self.0.clients.lock().await.is_empty()
    }

    #[cfg(test)]
    fn downgrade_for_test(&self) -> std::sync::Weak<NodeInner> {
        Arc::downgrade(&self.0)
    }

    #[cfg(test)]
    pub(crate) fn set_client_open_hook(&self, hook: Option<TestClientOpenHook>) {
        *self.0.test_client_open_hook.lock().unwrap() = hook;
    }
}

async fn open_chain_resources(
    node: Node,
    chain: ChainDir,
    prior_content: Option<DiskStore>,
) -> ChainInitOutcome {
    let chain_for_persist = chain.clone();
    tokio::task::spawn_blocking(move || chain_for_persist.persist_if_missing())
        .await
        .map_err(|error| format!("chain profile worker failed: {error}"))?
        .map_err(|error| error.to_string())?;
    let content = match prior_content.clone() {
        Some(content) => content,
        None => {
            let content = crate::chain_home::open_client_content(&chain)
                .await
                .map_err(|error| error.to_string())?;
            #[cfg(test)]
            {
                let hook = node.0.test_client_open_hook.lock().unwrap().clone();
                if let Some(hook) = hook {
                    hook().await;
                }
            }
            content
        }
    };
    let node_for_owner = node.clone();
    let chain_for_owner = chain.clone();
    match tokio::task::spawn_blocking(move || {
        let principal = node_for_owner.owner_authenticator()?;
        let settlement = node_for_owner.settlement_signer()?.party_key();
        ClientOwner::new(principal, settlement, &chain_for_owner)
            .map(Arc::new)
            .map_err(|error| Error::Other(error.into()))
    })
    .await
    {
        Ok(Ok(owner)) => Ok(ClientResources {
            content,
            owner: Some(owner),
        }),
        Ok(Err(error)) => {
            if prior_content.is_none() {
                content.close().await;
            }
            Err(error.to_string())
        }
        Err(error) => {
            if prior_content.is_none() {
                content.close().await;
            }
            Err(format!("client owner worker failed: {error}"))
        }
    }
}

/// A resolved, typed execution target with private validated payloads and an
/// immutable instance identifier.
#[derive(Clone)]
pub enum Target {
    /// Local Compute or locally hosted HTTP Fetch service.
    Local(LocalTarget),
    /// Validated signed grant offer and selected resource.
    Grant(GrantTarget),
    /// Validated paid provider terms; state and endpoints activate lazily.
    Paid(PaidTarget),
}

#[derive(Clone)]
pub struct LocalTarget {
    instance: u64,
    evaluator: Option<String>,
    pub(crate) kind: LocalKind,
}

#[derive(Clone)]
#[cfg_attr(not(feature = "compute"), allow(dead_code))]
pub(crate) enum LocalKind {
    Compute {
        execution: crate::execution::local::LocalExecution,
        timeout: Duration,
    },
    Fetch {
        execution: hellas_executor::ExecutorHandle,
        policy: InvocationPolicy,
    },
}

#[derive(Clone)]
pub struct GrantTarget {
    instance: u64,
    node: Option<NodeRef>,
    pub(crate) policy: Box<GrantPolicy>,
    provider: ProviderAddress,
    pub(crate) options: Box<GrantSessionOptions>,
    pub(crate) transport: Option<GrantTransport>,
    pub(crate) channel: Arc<grant::GrantChannel>,
    pub(crate) scoped: bool,
    evaluator: Option<String>,
}

/// What opens a paid session: its options, endpoint, settlement key and payer.
pub(crate) type PaidSessionParts = (
    PaidWorkOptions,
    iroh::Endpoint,
    Secp256k1Signer,
    Arc<ClientOwner>,
);

#[derive(Clone)]
pub struct PaidTarget {
    pub(crate) instance: u64,
    pub(crate) state: PaidTargetState,
}

#[derive(Clone)]
pub(super) enum PaidTargetState {
    Lazy(Box<LazyPaidTarget>),
    /// Activated for a daemon or gateway, sharing one observer and session slot.
    Resident(Box<paid::ResidentPaid>),
}

#[derive(Clone)]
pub(super) struct LazyPaidTarget {
    node: NodeRef,
    spec: PaidTargetSpec,
    config: crate::work_config::WorkConfig,
    policy: Option<InvocationPolicy>,
    pub(super) scoped_gate: Arc<tokio::sync::Mutex<()>>,
}

impl LocalTarget {
    pub(crate) fn fetch(
        execution: hellas_executor::ExecutorHandle,
        policy: InvocationPolicy,
    ) -> Self {
        Self {
            instance: rand::random(),
            evaluator: None,
            kind: LocalKind::Fetch { execution, policy },
        }
    }

    pub fn instance(&self) -> u64 {
        self.instance
    }

    pub fn evaluator(&self) -> Option<&str> {
        self.evaluator.as_deref()
    }

    pub fn policy(&self) -> Option<&InvocationPolicy> {
        match &self.kind {
            LocalKind::Compute { .. } => None,
            LocalKind::Fetch { policy, .. } => Some(policy),
        }
    }
}

impl GrantTarget {
    #[cfg(test)]
    pub(crate) fn channel(&self) -> &Arc<grant::GrantChannel> {
        &self.channel
    }

    pub fn instance(&self) -> u64 {
        self.instance
    }

    pub fn policy(&self) -> &GrantPolicy {
        &self.policy
    }

    pub fn provider(&self) -> ProviderAddress {
        self.provider
    }

    pub fn offer(&self) -> &Offer {
        self.options.target.offer()
    }

    pub fn evaluator(&self) -> Option<&str> {
        self.evaluator.as_deref()
    }

    pub(crate) async fn resolve_transport(&self) -> Result<GrantTransport> {
        match &self.transport {
            Some(transport) => Ok(transport.clone()),
            None => {
                let node = self
                    .node
                    .as_ref()
                    .ok_or_else(|| Error::Invalid("grant target has no transport".into()))?
                    .upgrade()?;
                Ok(GrantTransport::Remote(node.grant_endpoint().await?))
            }
        }
    }

    /// Fetch remote model content offered over this grant's authenticated transport.
    pub async fn model_content(
        &self,
        node: iroh::EndpointId,
    ) -> anyhow::Result<hellas_store::content::RemoteStore<hellas_wire::iroh::IrohTransport>> {
        let transport = self.resolve_transport().await?;
        self.options.model_content(node, &transport).await
    }

    pub async fn render_policy(&self) -> Result<InvocationPolicy> {
        let transport = self.resolve_transport().await?;
        Ok(self
            .options
            .current_invocation_policy(self.policy.resource, &transport)
            .await
            .map_err(ExecutionError::from)?)
    }

    /// Bind the node's endpoint and drop the reference to the node itself.
    async fn activate(mut self) -> Result<Self> {
        self.transport = Some(self.resolve_transport().await?);
        self.node = None;
        Ok(self)
    }
}

impl PaidTarget {
    pub fn instance(&self) -> u64 {
        self.instance
    }

    pub fn provider(&self) -> ProviderAddress {
        match &self.state {
            PaidTargetState::Lazy(lazy) => lazy.spec.provider,
            PaidTargetState::Resident(paid) => paid.options.provider,
        }
    }

    pub fn evaluator(&self) -> Option<&str> {
        match &self.state {
            PaidTargetState::Lazy(lazy) => lazy.spec.evaluator.as_deref(),
            PaidTargetState::Resident(_) => None,
        }
    }

    pub fn policy(&self) -> Option<&InvocationPolicy> {
        match &self.state {
            PaidTargetState::Lazy(lazy) => lazy.policy.as_ref(),
            PaidTargetState::Resident(paid) => paid.policy.as_ref(),
        }
    }

    pub fn max_price(&self) -> u64 {
        match &self.state {
            PaidTargetState::Lazy(lazy) => lazy.spec.max_price,
            PaidTargetState::Resident(paid) => paid.options.expected_price,
        }
    }

    fn funding(&self) -> SessionFundingOptions {
        match &self.state {
            PaidTargetState::Lazy(lazy) => lazy.spec.funding.clone(),
            PaidTargetState::Resident(paid) => paid.funding.clone(),
        }
    }

    pub(crate) fn durable_chain(&self) -> &ChainDir {
        match &self.state {
            PaidTargetState::Lazy(lazy) => &lazy.spec.chain,
            PaidTargetState::Resident(paid) => &paid.options.config.chain,
        }
    }

    pub(crate) fn principal(&self) -> Result<PrincipalId> {
        match &self.state {
            PaidTargetState::Lazy(lazy) => lazy.node()?.purchase_principal(),
            PaidTargetState::Resident(paid) => Ok(paid.principal()),
        }
    }

    /// Materialize the paid session parts only when opening a live session or settling.
    pub(crate) async fn session_parts(&self) -> Result<PaidSessionParts> {
        self.session_parts_within(None).await
    }

    /// Materialize the paid session parts bounded by `deadline`, checking expiry
    /// before persisting chain metadata, opening stores, or binding endpoints.
    pub(crate) async fn session_parts_within(
        &self,
        deadline: Option<SystemTime>,
    ) -> Result<PaidSessionParts> {
        match &self.state {
            PaidTargetState::Lazy(lazy) => {
                let node = lazy.node()?;
                crate::execution::check_deadline(node.context(), deadline)
                    .map_err(|stopped| Error::from(ExecutionError::from(stopped)))?;
                let (owner, content) = node
                    .client_resources_within(&lazy.spec.chain, deadline)
                    .await?;
                crate::execution::within(node.context(), deadline, async {
                    let options =
                        lazy.spec
                            .work_options(lazy.config.clone(), node.context(), content);
                    let endpoint = node.paid_endpoint().await?;
                    let settlement = node.settlement_signer()?.clone();
                    Ok((options, endpoint, settlement, owner))
                })
                .await
                .map_err(|stopped| Error::from(ExecutionError::from(stopped)))?
            }
            PaidTargetState::Resident(paid) => {
                crate::execution::check_deadline(&paid.options.context, deadline)
                    .map_err(|stopped| Error::from(ExecutionError::from(stopped)))?;
                let owner = paid.require_owner()?;
                Ok((
                    paid.options.clone(),
                    paid.endpoint.clone(),
                    paid.settlement_key.clone(),
                    owner,
                ))
            }
        }
    }

    /// Quote paid work without funding a setup. Updates accepted price and policy.
    pub async fn quote(&mut self, deadline: Option<SystemTime>) -> Result<PaidQuote> {
        let _lifecycle = match &self.state {
            PaidTargetState::Lazy(lazy) => {
                let node = lazy.node()?;
                Some(
                    crate::execution::within(node.context(), deadline, node.enter_open())
                        .await
                        .map_err(|stopped| Error::from(ExecutionError::from(stopped)))??,
                )
            }
            PaidTargetState::Resident(_) => None,
        };
        let (options, endpoint, settlement, owner) = self.session_parts_within(deadline).await?;
        let quote_fut = owner.request_quote(&options, &endpoint, &settlement, deadline);
        let quote = match &self.state {
            PaidTargetState::Lazy(lazy) => {
                let node = lazy.node()?;
                tokio::select! {
                    () = node.0.shutdown_cancel.cancelled() => {
                        return Err(Error::Unavailable("node is shutting down".into()));
                    }
                    result = quote_fut => result.map_err(ExecutionError::from)?,
                }
            }
            PaidTargetState::Resident(_) => quote_fut.await.map_err(ExecutionError::from)?,
        };
        match &mut self.state {
            PaidTargetState::Lazy(lazy) => {
                lazy.spec.max_price = quote.policy.fixed_price;
                lazy.policy = Some(quote.policy.invocation_policy.clone());
            }
            PaidTargetState::Resident(paid) => {
                paid.options.expected_price = quote.policy.fixed_price;
                paid.policy = Some(quote.policy.invocation_policy.clone());
            }
        }
        Ok(quote)
    }

    /// Open the client resources and endpoint once, and keep them for a gateway.
    pub(crate) async fn activate(self) -> Result<Self> {
        let PaidTargetState::Lazy(lazy) = &self.state else {
            return Ok(self);
        };
        let node = lazy.node()?;
        let (options, endpoint, settlement, owner) = self.session_parts().await?;
        let channels = lazy.spec.observed.then(|| {
            node.observers()
                .provider(&options.config, options.provider.node)
        });
        Ok(Self {
            instance: self.instance,
            state: PaidTargetState::Resident(Box::new(paid::ResidentPaid::new(
                channels,
                lazy.policy.clone(),
                options,
                endpoint,
                settlement,
                owner,
                lazy.spec.funding.clone(),
            ))),
        })
    }
}

impl LazyPaidTarget {
    pub(super) fn node(&self) -> Result<Node> {
        self.node.upgrade()
    }
}

impl Target {
    fn node_ref(&mut self) -> Option<&mut NodeRef> {
        match self {
            Self::Grant(grant) => grant.node.as_mut(),
            Self::Paid(PaidTarget {
                state: PaidTargetState::Lazy(lazy),
                ..
            }) => Some(&mut lazy.node),
            _ => None,
        }
    }

    fn downgrade_for_registry(mut self) -> Self {
        if let Some(reference) = self.node_ref()
            && let NodeRef::Strong(node) = reference
        {
            *reference = NodeRef::Weak(Arc::downgrade(&node.0));
        }
        self
    }

    fn upgrade_from_registry(&self) -> Result<Self> {
        let mut target = self.clone();
        if let Some(reference) = target.node_ref() {
            *reference = NodeRef::Strong(reference.upgrade()?);
        }
        Ok(target)
    }

    pub fn instance(&self) -> u64 {
        match self {
            Self::Local(local) => local.instance(),
            Self::Grant(grant) => grant.instance(),
            Self::Paid(paid) => paid.instance(),
        }
    }

    pub fn evaluator(&self) -> Option<&str> {
        match self {
            Self::Local(local) => local.evaluator(),
            Self::Grant(grant) => grant.evaluator(),
            Self::Paid(paid) => paid.evaluator(),
        }
    }

    pub fn policy(&self) -> Option<&InvocationPolicy> {
        match self {
            Self::Local(local) => local.policy(),
            Self::Grant(grant) => Some(&grant.policy.invocation_policy),
            Self::Paid(paid) => paid.policy(),
        }
    }

    pub async fn render_policy(&self) -> Result<Option<InvocationPolicy>> {
        match self {
            Self::Grant(grant) => grant.render_policy().await.map(Some),
            _ => Ok(self.policy().cloned()),
        }
    }

    pub async fn quote(&mut self, deadline: Option<SystemTime>) -> Result<Option<PaidQuote>> {
        match self {
            Self::Paid(paid) => paid.quote(deadline).await.map(Some),
            Self::Local(_) | Self::Grant(_) => Ok(None),
        }
    }

    /// Human-readable provider identifier for CLI output.
    pub fn provider_label(&self, local_producer: &ProducerSigningKey) -> String {
        match self {
            Self::Paid(paid) => paid.provider().to_string(),
            Self::Grant(grant) => grant.provider().to_string(),
            Self::Local(_) => hex::encode(local_producer.public_key().bytes()),
        }
    }

    /// Hold the resources a daemon or gateway keeps across requests.
    pub(crate) async fn activate(self) -> Result<Self> {
        match self {
            Self::Grant(grant) => grant.activate().await.map(Self::Grant),
            Self::Paid(paid) => paid.activate().await.map(Self::Paid),
            local @ Self::Local(_) => Ok(local),
        }
    }
}

/// Targets over parts a test already holds, instead of resolved ones.
#[cfg(any(test, feature = "integration-tests", feature = "test-support"))]
impl Target {
    pub fn fetch_from_parts(
        execution: hellas_executor::ExecutorHandle,
        policy: InvocationPolicy,
    ) -> Self {
        Self::Local(LocalTarget::fetch(execution, policy))
    }

    pub fn grant_from_parts(
        policy: GrantPolicy,
        options: GrantSessionOptions,
        transport: GrantTransport,
    ) -> Self {
        Self::Grant(GrantTarget {
            instance: rand::random(),
            node: None,
            provider: ProviderAddress::of(&options.target.offer().provider)
                .expect("a pinned offer names its provider"),
            evaluator: policy.backend_evaluator.clone(),
            policy: Box::new(policy),
            options: Box::new(options),
            transport: Some(transport),
            channel: Default::default(),
            scoped: true,
        })
    }

    /// The activated target a gateway holds.
    pub fn resident_from_parts(
        policy: Option<InvocationPolicy>,
        options: PaidWorkOptions,
        endpoint: iroh::Endpoint,
        settlement: Secp256k1Signer,
        owner: Arc<ClientOwner>,
    ) -> Self {
        Self::Paid(PaidTarget {
            instance: rand::random(),
            state: PaidTargetState::Resident(Box::new(paid::ResidentPaid::new(
                None,
                policy,
                options,
                endpoint,
                settlement,
                owner,
                Default::default(),
            ))),
        })
    }

    /// The target a direct caller resolves, and its node already holding `owner`.
    pub fn paid_from_parts(
        options: PaidWorkOptions,
        endpoint: iroh::Endpoint,
        settlement: Secp256k1Signer,
        producer: ProducerSigningKey,
        owner: Arc<ClientOwner>,
    ) -> (Node, Self) {
        let chain = options.config.chain.clone();
        let node = Node::open_sync(NodeConfig {
            home: chain.home().clone(),
            chain: chain.clone(),
            context: options.context.child("node"),
            identity: IdentitySlot::Fixed(LoadedIdentity {
                transport: endpoint.secret_key().clone(),
                settlement,
                producer: Arc::new(producer),
            }),
            owner: OwnerSlot::Service(Some(owner.authenticator())),
            shared_consumer_endpoint: true,
        })
        .expect("a node opens nothing");
        node.0.paid_endpoint.set(endpoint).expect("a new node");
        node.0.clients.try_lock().expect("a new node").insert(
            chain.as_path().to_owned(),
            ChainSlot::Ready(ClientResources {
                content: options.content,
                owner: Some(owner),
            }),
        );
        let scoped_gate = node.scoped_paid_gate(&chain, options.provider.node);
        let target = Self::Paid(PaidTarget {
            instance: rand::random(),
            state: PaidTargetState::Lazy(Box::new(LazyPaidTarget {
                node: NodeRef::Strong(node.clone()),
                spec: PaidTargetSpec::new(
                    chain,
                    options.provider,
                    options.provider_addrs,
                    options.assurance,
                    options.apple_policy,
                    options.expected_price,
                    options.acceptance,
                    options.timeout,
                    None,
                ),
                config: options.config,
                policy: None,
                scoped_gate,
            })),
        });
        (node, target)
    }

    /// The endpoint requests reach their provider through, once activated.
    pub fn endpoint(&self) -> Option<&iroh::Endpoint> {
        match self {
            Self::Paid(paid) => paid.resident().map(|paid| &paid.endpoint),
            Self::Grant(grant) => match &grant.transport {
                Some(GrantTransport::Remote(endpoint)) => Some(endpoint),
                _ => None,
            },
            Self::Local(_) => None,
        }
    }
}

#[cfg(test)]
mod tests;
