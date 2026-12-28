use super::Result;
use crate::node::{Node, NodeConfig, PaidTargetSpec, Target, TargetSpec};
use crate::{BackendEntry, daemon_config::BackendKind};
use commonware_runtime::Supervisor as _;
use hellas_attestation::ApplePolicy;
use hellas_auth::authority::{NodeKey, PrincipalId};
use hellas_store::content::DiskStore;
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};
mod models;
#[cfg(feature = "compute")]
use models::Files;
pub(super) use models::ModelIndex;

pub struct Options {
    pub discovery: bool,
    pub endpoint: Option<iroh::Endpoint>,
    pub remote_control: crate::node_control::RemoteControlAdmission,
    pub prover: Option<Arc<dyn hellas_attestation::RootProver>>,
    pub home: hellas_private::StoreLocation,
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
                &self.home,
                &hellas_chain::genesis::ChainProfile::custom(profile.clone())?,
            )?),
            None => Ok(self.chain.clone()),
        }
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

    fn paid_spec(&self, kind: &BackendKind) -> Result<PaidTargetSpec> {
        let BackendKind::Paid {
            addresses,
            timeout_seconds,
            chain,
            provider,
            max_price,
            acceptance,
            evaluator,
            assurance,
            require_apple_app_id,
            require_apple_cdhash,
        } = kind
        else {
            return Err("not a paid backend".into());
        };
        Ok(PaidTargetSpec::new(
            self.chain_dir(chain)?,
            provider.parse()?,
            addresses.clone(),
            *assurance,
            ApplePolicy::from_requirements(
                require_apple_app_id.as_deref(),
                require_apple_cdhash.as_deref(),
            )?,
            *max_price,
            (**acceptance).into(),
            timeout_seconds.map(std::time::Duration::from_secs),
            evaluator.clone(),
        )
        .observed())
    }

    /// The policy a paid backend's provider offers, read by a quote before any funding.
    pub async fn offered_policy(
        &self,
        backend: &crate::daemon_config::Backend,
    ) -> Result<hellas_rpc::protocol::invocation::InvocationPolicy> {
        let spec = self.paid_spec(&backend.kind)?;
        // Quoting uses the same terms without opening client stores.
        let paid = spec.work_options(spec.work_config()?, &self.context, self.content.clone());
        paid.config.chain.persist()?;
        let endpoint = crate::paid_client::bind_paid_endpoint(crate::node::daemon_consumer_key(
            &self.transport,
        ))
        .await?;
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
    node: Node,
    pub paid: tokio::sync::Mutex<BTreeMap<PathBuf, Arc<super::iroh_listener::Paid>>>,
    pub endpoint: tokio::sync::Mutex<Option<iroh::Endpoint>>,
    #[cfg(feature = "compute")]
    indexed: tokio::sync::Mutex<Files>,
    models: tokio::sync::Mutex<BTreeMap<hellas_client::model::ModelSpec, models::Cached>>,
}

impl BackendEntry {
    pub(super) fn unavailable(configured: &crate::daemon_config::Backend, reason: String) -> Self {
        let evaluator = match &configured.kind {
            BackendKind::Local { evaluator, .. }
            | BackendKind::Grant { evaluator, .. }
            | BackendKind::Paid { evaluator, .. } => evaluator.clone(),
            BackendKind::Fetch { .. } => None,
        };
        Self {
            target: Err(reason),
            evaluator,
            max_in_flight: configured.max_in_flight,
        }
    }
    pub(super) fn info(&self, id: &str) -> hellas_gateway::BackendInfo {
        hellas_gateway::BackendInfo {
            id: id.into(),
            instance: self
                .target
                .as_ref()
                .map_or_else(|_| rand::random(), Target::instance),
            evaluator: self.evaluator.clone(),
            max_in_flight: self.max_in_flight.get(),
            in_flight: 0,
            down: self.target.is_err(),
            error: self.target.as_ref().err().cloned(),
        }
    }
    /// Open the paid state that waited for the configuration to commit.
    pub(super) async fn activate(mut self, runtime: &Runtime) -> Result<Self> {
        if let Ok(target @ Target::Paid(_)) = self.target {
            if let Target::Paid(paid) = &target
                && paid.resident().is_none()
            {
                runtime.publish_chain_profile(paid.durable_chain())?;
            }
            self.target = Ok(target.activate().await?);
        }
        Ok(self)
    }
}

impl Runtime {
    pub fn new(mut options: Options) -> Self {
        let node = Node::open_sync(NodeConfig::service(
            options.home.clone(),
            options.chain.clone(),
            options.signer.clone(),
            &options.transport,
            options.settlement.clone(),
            options.owner.clone(),
            options.context.child("node"),
        ))
        .expect("service node config is infallible");
        Self {
            endpoint: tokio::sync::Mutex::new(options.endpoint.take()),
            options,
            node,
            paid: Default::default(),
            #[cfg(feature = "compute")]
            indexed: Default::default(),
            models: Default::default(),
        }
    }

    pub fn consumer_endpoints(&self) -> impl Iterator<Item = iroh::Endpoint> {
        self.node.consumer_endpoints().into_iter()
    }

    pub(super) fn grant_channels(
        &self,
    ) -> Arc<std::sync::Mutex<crate::node::grant::GrantChannels>> {
        self.node.grant_channels()
    }

    pub(super) fn publish_chain_profile(
        &self,
        chain: &hellas_chain::chain_dir::ChainDir,
    ) -> Result<()> {
        self.node.publish_chain_profile(chain)?;
        Ok(())
    }

    pub async fn shutdown(&self) -> Result<()> {
        let mut failure = None;
        for paid in self.paid.lock().await.values() {
            if let Err(error) = paid.shutdown().await {
                failure.get_or_insert(error);
            }
        }
        if let Err(error) = self.node.shutdown().await {
            failure.get_or_insert(error.into());
        }
        failure.map_or(Ok(()), Err)
    }

    pub async fn restore_payer_channels(&self) -> Result<()> {
        let fallback_owner = if self.options.owner.is_none() {
            self.options.node.owner().await.ok()
        } else {
            None
        };
        self.node.restore_payer_channels(fallback_owner).await?;
        Ok(())
    }

    pub async fn open_backend(
        &self,
        configured: &crate::daemon_config::Backend,
        execution: &crate::daemon_config::Execution,
    ) -> Result<BackendEntry> {
        #[cfg(not(feature = "compute"))]
        let _ = execution;
        let spec = match &configured.kind {
            BackendKind::Fetch { .. } => TargetSpec::Fetch {
                configured: Box::new(configured.clone()),
            },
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
                let bundle = hellas_client::grant::access_bundle::AccessBundle::decode(
                    &base64::Engine::decode(
                        &base64::engine::general_purpose::STANDARD,
                        access.as_deref().ok_or("missing grant access")?,
                    )?,
                    &principal,
                    &holder,
                )?;
                TargetSpec::GrantBundle {
                    bundle: Box::new(bundle),
                    provider: None,
                    assurance: *assurance,
                    apple_policy: ApplePolicy::from_requirements(
                        require_apple_app_id.as_deref(),
                        require_apple_cdhash.as_deref(),
                    )?,
                    resource: *resource,
                    evaluator: evaluator.clone(),
                    control_timeout: std::time::Duration::from_secs(90),
                }
            }
            BackendKind::Paid { .. } => {
                TargetSpec::Paid(Box::new(self.options.paid_spec(&configured.kind)?))
            }
            BackendKind::Local { evaluator, .. } => {
                #[cfg(not(feature = "compute"))]
                {
                    let _ = evaluator;
                    return Err("local backends require the compute build".into());
                }
                #[cfg(feature = "compute")]
                TargetSpec::LocalCompute {
                    content: self.options.content.clone(),
                    evaluator: evaluator.clone(),
                    execution: Box::new(execution.clone()),
                    timeout: std::time::Duration::from_secs(86_400),
                }
            }
        };
        let target = match self.node.resolve(spec).await? {
            // Paid state opens only once the configuration commits.
            paid @ Target::Paid(_) => paid,
            target => target.activate().await?,
        };
        Ok(BackendEntry {
            evaluator: target.evaluator().map(str::to_owned),
            target: Ok(target),
            max_in_flight: configured.max_in_flight,
        })
    }
}
