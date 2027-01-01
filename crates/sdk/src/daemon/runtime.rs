use super::Result;
use crate::{Backend, BackendEntry, BackendState, daemon_config::BackendKind};
use commonware_runtime::Supervisor as _;
use hellas_attestation::ApplePolicy;
use hellas_auth::authority::{NodeKey, PrincipalId};
use hellas_store::content::DiskStore;
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};
mod models;
#[cfg(feature = "compute")]
use models::Files;
pub(super) use models::ModelIndex;

/// Opens the GPU runtime local backends execute on.
#[cfg(all(feature = "compute", not(test)))]
const OPEN_GPU: hellas_executor::catena::OpenGpu = hellas_executor::catena::Gpu::open;
/// Daemon unit tests run local backends on a fake device.
#[cfg(all(feature = "compute", test))]
const OPEN_GPU: hellas_executor::catena::OpenGpu = crate::test_support::open_gpu;

pub struct Options {
    pub discovery: bool,
    pub endpoint: Option<iroh::Endpoint>,
    pub remote_control: crate::node_control::RemoteControlAdmission,
    pub prover: Option<Arc<dyn hellas_attestation::RootProver>>,
    /// The home this daemon keeps its state in.
    pub database: hellas_storage::home::HomeDatabase,
    pub signer: Arc<hellas_auth::ProducerSigningKey>,
    pub transport: iroh::SecretKey,
    pub settlement: hellas_kernel::Secp256k1Signer,
    pub owner: Option<Arc<dyn hellas_authority::authenticator::Authenticator>>,
    pub chain: hellas_chain::chain_dir::ChainDir,
    pub node: hellas_authority::node::NodeCoordinator,
    /// The daemon's runtime context; its gateway and fetch providers take children.
    pub context: commonware_runtime::tokio::Context,
    /// Provider content; the core restores all retained chains before cleanup.
    pub content: DiskStore,
    /// Bounds on how long an HTTP client may take to send a request.
    pub request_timeouts: hellas_gateway::RequestTimeouts,
}

impl Options {
    pub(super) fn chain_dir(
        &self,
        profile: &Option<hellas_chain::genesis::CustomChainFile>,
    ) -> Result<hellas_chain::chain_dir::ChainDir> {
        match profile {
            Some(profile) => Ok(hellas_chain::chain_dir::ChainDir::prepare(
                self.database.home(),
                &hellas_chain::genesis::ChainProfile::custom(profile.clone())?,
            )?),
            None => Ok(self.chain.clone()),
        }
    }

    pub(super) fn work_config(
        &self,
        chain: hellas_chain::chain_dir::ChainDir,
    ) -> Result<crate::work_config::WorkConfig> {
        let database = self.database.clone();
        Ok(crate::work_config::WorkConfig::from_chain_dir(
            chain, database,
        )?)
    }

    fn principal(&self) -> Result<PrincipalId> {
        Ok(PrincipalId::from_public_key(hellas_auth::PublicKey::P256(
            self.owner
                .as_ref()
                .ok_or("a consumer backend requires the owner identity")?
                .public_key()?
                .to_compressed(),
        ))?)
    }

    /// Outgoing sessions share one endpoint, distinct from the enrolled listener.
    pub(super) fn consumer_key(&self) -> iroh::SecretKey {
        let key = hellas_auth::hash_tuple(
            "hellas.daemon.client-transport.v1",
            &[&self.transport.to_bytes()],
        );
        iroh::SecretKey::from_bytes(key.as_bytes())
    }

    fn paid_work(&self, kind: &BackendKind) -> Result<crate::paid_client::PaidWorkOptions> {
        let BackendKind::Paid {
            addresses,
            timeout_seconds,
            chain,
            provider,
            max_price,
            acceptance,
            assurance,
            require_apple_app_id,
            require_apple_cdhash,
            ..
        } = kind
        else {
            return Err("not a paid backend".into());
        };
        Ok(crate::paid_client::PaidWorkOptions {
            // Quoting reads no content. Activation supplies the recovered client store.
            content: self.content.clone(),
            config: self.work_config(self.chain_dir(chain)?)?,
            provider: provider.parse()?,
            provider_addrs: addresses.clone(),
            assurance: *assurance,
            apple_policy: ApplePolicy::from_requirements(
                require_apple_app_id.as_deref(),
                require_apple_cdhash.as_deref(),
            )?,
            expected_price: *max_price,
            acceptance: (**acceptance).into(),
            timeout: timeout_seconds.map(std::time::Duration::from_secs),
            context: Arc::new(self.context.child("paid_work")),
        })
    }

    /// The policy a paid backend's provider offers, read by a quote before any funding.
    pub async fn offered_policy(
        &self,
        backend: &crate::daemon_config::Backend,
    ) -> Result<hellas_rpc::protocol::invocation::InvocationPolicy> {
        let paid = self.paid_work(&backend.kind)?;
        paid.config.chain.persist()?;
        let endpoint = crate::paid_client::bind_paid_endpoint(self.consumer_key()).await?;
        let quote = crate::paid_client::request_paid_quote(
            &paid,
            &endpoint,
            &self.settlement,
            self.principal()?,
            None,
        )
        .await;
        endpoint.close().await;
        Ok(quote?.policy.invocation_policy)
    }
}

pub(super) struct Runtime {
    pub options: Options,
    pub paid: tokio::sync::Mutex<BTreeMap<PathBuf, Arc<super::iroh_listener::Paid>>>,
    pub endpoint: tokio::sync::Mutex<Option<iroh::Endpoint>>,
    clients: tokio::sync::Mutex<BTreeMap<PathBuf, ClientResources>>,
    observers: crate::paid_client::PayerChannels,
    consumer: tokio::sync::OnceCell<iroh::Endpoint>,
    #[cfg(feature = "compute")]
    executors:
        tokio::sync::Mutex<std::collections::BTreeMap<String, hellas_executor::ExecutorHandle>>,
    #[cfg(feature = "compute")]
    indexed: tokio::sync::Mutex<Files>,
    models: tokio::sync::Mutex<BTreeMap<hellas_client::model::ModelSpec, models::Cached>>,
}

struct ClientResources {
    content: DiskStore,
    owner: Option<Arc<crate::client_owner::ClientOwner>>,
}

pub(super) enum PreparedBackend {
    Ready(Box<BackendEntry>),
    Paid {
        options: Box<crate::paid_client::PaidWorkOptions>,
        endpoint: iroh::Endpoint,
        evaluator: Option<String>,
        capacity: std::num::NonZeroUsize,
    },
}
impl PreparedBackend {
    pub fn ready(entry: BackendEntry) -> Self {
        Self::Ready(Box::new(entry))
    }
    pub fn unavailable(configured: &crate::daemon_config::Backend, reason: String) -> Self {
        let evaluator = match &configured.kind {
            BackendKind::Local { evaluator, .. }
            | BackendKind::Grant { evaluator, .. }
            | BackendKind::Paid { evaluator, .. } => evaluator.clone(),
            BackendKind::Fetch { .. } => None,
        };
        Self::ready(BackendEntry {
            backend: Backend::unavailable(reason),
            evaluator,
            max_in_flight: configured.max_in_flight,
        })
    }
    pub fn info(&self, id: &str) -> hellas_gateway::BackendInfo {
        let (evaluator, capacity) = match self {
            Self::Ready(entry) => (&entry.evaluator, entry.max_in_flight),
            Self::Paid {
                evaluator,
                capacity,
                ..
            } => (evaluator, *capacity),
        };
        hellas_gateway::BackendInfo {
            id: id.into(),
            instance: rand::random(),
            evaluator: evaluator.clone(),
            max_in_flight: capacity.get(),
            in_flight: 0,
            down: matches!(self, Self::Ready(entry) if entry.backend.error().is_some()),
            error: match self {
                Self::Ready(entry) => entry.backend.error(),
                _ => None,
            },
        }
    }
    pub async fn activate(self, runtime: &Runtime) -> Result<BackendEntry> {
        match self {
            Self::Ready(entry) => Ok(*entry),
            Self::Paid {
                mut options,
                endpoint,
                evaluator,
                capacity,
            } => {
                options.config.chain.persist()?;
                let (owner, content) = runtime.client_resources(&options.config).await?;
                options.content = content;
                let backend = Backend::observed_paid(
                    Some(
                        runtime
                            .observers
                            .provider(&options.config, options.provider.node),
                    ),
                    None,
                    *options,
                    endpoint,
                    runtime.options.settlement.clone(),
                    owner,
                );
                if let crate::BackendState::Paid(paid) = &backend.state {
                    for channel in paid.channels.entries() {
                        paid.channels.recover(paid, channel);
                    }
                }
                Ok(BackendEntry {
                    backend,
                    evaluator,
                    max_in_flight: capacity,
                })
            }
        }
    }
}

impl Runtime {
    pub fn new(mut options: Options) -> Self {
        Self {
            endpoint: tokio::sync::Mutex::new(options.endpoint.take()),
            options,
            paid: Default::default(),
            clients: Default::default(),
            observers: Default::default(),
            consumer: Default::default(),
            #[cfg(feature = "compute")]
            executors: Default::default(),
            #[cfg(feature = "compute")]
            indexed: Default::default(),
            models: Default::default(),
        }
    }

    pub fn consumer_endpoints(&self) -> impl Iterator<Item = iroh::Endpoint> {
        self.consumer.get().cloned().into_iter()
    }

    pub(super) async fn consumer_endpoint(&self) -> Result<iroh::Endpoint> {
        Ok(self
            .consumer
            .get_or_try_init(|| crate::paid_client::bind_paid_endpoint(self.options.consumer_key()))
            .await?
            .clone())
    }

    pub async fn shutdown(&self) -> Result<()> {
        let mut failure = None;
        for paid in self.paid.lock().await.values() {
            if let Err(error) = paid.shutdown().await {
                failure.get_or_insert(error);
            }
        }
        self.observers.shutdown().await;
        for resources in self.clients.lock().await.values() {
            resources.content.close().await;
        }
        if let Some(endpoint) = self.consumer.get() {
            endpoint.close().await;
        }
        failure.map_or(Ok(()), Err)
    }

    pub async fn restore_payer_channels(&self) -> Result<()> {
        let mut clients = self.clients.lock().await;
        for chain in hellas_chain::chain_dir::ChainDir::discover(self.options.database.home())? {
            let path = chain.as_path().to_owned();
            let config = self.options.work_config(chain)?;
            if config
                .setups(hellas_kernel::Side::A)
                .all()
                .await?
                .is_empty()
            {
                continue;
            }
            let principal = match self.options.owner {
                Some(_) => self.options.principal()?,
                None => self.options.node.owner().await?,
            };
            let content = crate::chain_home::open_client_content(&config).await?;
            self.observers
                .restore(
                    &self.options.context,
                    &config,
                    &content,
                    principal,
                    &self.options.settlement,
                )
                .await?;
            clients.insert(
                path,
                ClientResources {
                    content,
                    owner: None,
                },
            );
        }
        Ok(())
    }

    pub async fn client_resources(
        &self,
        config: &crate::work_config::WorkConfig,
    ) -> Result<(Arc<crate::client_owner::ClientOwner>, DiskStore)> {
        let chain = &config.chain;
        let mut clients = self.clients.lock().await;
        let resources = match clients.entry(chain.as_path().to_owned()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => entry.insert(ClientResources {
                content: crate::chain_home::open_client_content(config).await?,
                owner: None,
            }),
        };
        if let Some(owner) = &resources.owner {
            return Ok((owner.clone(), resources.content.clone()));
        }
        let principal = self
            .options
            .owner
            .clone()
            .ok_or("a paid backend requires the owner identity")?;
        let owner = Arc::new(crate::client_owner::ClientOwner::new(
            principal,
            self.options.settlement.party_key(),
            config,
        )?);
        resources.owner = Some(owner.clone());
        Ok((owner, resources.content.clone()))
    }

    pub async fn open_backend(
        &self,
        configured: &crate::daemon_config::Backend,
        execution: &crate::daemon_config::Execution,
    ) -> Result<PreparedBackend> {
        #[cfg(not(feature = "compute"))]
        let _ = execution;
        let (backend, evaluator) = match &configured.kind {
            BackendKind::Fetch { .. } => (
                configured
                    .open_fetch(
                        self.options.signer.clone(),
                        self.options.context.child("fetch"),
                    )
                    .await?,
                None,
            ),
            BackendKind::Grant {
                access,
                resource,
                evaluator,
                assurance,
                require_apple_app_id,
                require_apple_cdhash,
            } => {
                let principal = self.options.principal()?;
                let holder = NodeKey::from_public_key(self.options.signer.public_key())?;
                let bundle = crate::access_bundle::AccessBundle::decode(
                    &base64::Engine::decode(
                        &base64::engine::general_purpose::STANDARD,
                        access.as_deref().ok_or("missing grant access")?,
                    )?,
                    &principal,
                    &holder,
                )?;
                let backend = crate::home::access_target(
                    bundle,
                    *resource,
                    None,
                    *assurance,
                    ApplePolicy::from_requirements(
                        require_apple_app_id.as_deref(),
                        require_apple_cdhash.as_deref(),
                    )?,
                    self.options.signer.clone(),
                    &self.options.database,
                    self.consumer_endpoint().await?,
                    self.options.context.child("grant_work"),
                )?;
                let advertised = match &backend.state {
                    BackendState::Grant(grant) => grant.policy.backend_evaluator.as_ref(),
                    _ => None,
                };
                if let (Some(configured), Some(advertised)) = (evaluator, advertised)
                    && configured != advertised
                {
                    return Err(
                        "grant backend evaluator differs from the provider's advertised evaluator"
                            .into(),
                    );
                }
                let evaluator = evaluator.as_ref().or(advertised).cloned();
                (backend, evaluator)
            }
            BackendKind::Paid { evaluator, .. } => {
                let options = self.options.paid_work(&configured.kind)?;
                let endpoint = self.consumer_endpoint().await?;
                return Ok(PreparedBackend::Paid {
                    options: Box::new(options),
                    endpoint,
                    evaluator: evaluator.clone(),
                    capacity: configured.max_in_flight,
                });
            }
            BackendKind::Local { evaluator, .. } => {
                #[cfg(not(feature = "compute"))]
                {
                    let _ = evaluator;
                    return Err("local backends require the compute build".into());
                }
                #[cfg(feature = "compute")]
                {
                    let gpu = hellas_executor::catena::Gpu::select(OPEN_GPU, evaluator.as_deref())?;
                    let evaluator = gpu.evaluator();
                    let mut executors = self.executors.lock().await;
                    let backend = if let Some(backend) = executors.get(&evaluator) {
                        backend.clone()
                    } else {
                        let backend = crate::execution::local::spawn(
                            self.options.signer.clone(),
                            hellas_executor::GpuConfig::new(gpu),
                            execution,
                            self.options.context.child("executor"),
                        )
                        .await?;
                        executors.insert(evaluator.clone(), backend.clone());
                        backend
                    };
                    drop(executors);
                    (
                        Backend::local(
                            crate::execution::local::LocalExecution {
                                backend,
                                content: self.options.content.clone(),
                            },
                            std::time::Duration::from_secs(86_400),
                        ),
                        Some(evaluator),
                    )
                }
            }
        };
        Ok(PreparedBackend::ready(BackendEntry {
            backend,
            evaluator,
            max_in_flight: configured.max_in_flight,
        }))
    }
}
