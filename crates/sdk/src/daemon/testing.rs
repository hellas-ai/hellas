//! Deterministic executors for integration tests, using the production daemon lifecycle.
use super::*;

impl crate::Backend {
    pub fn paid(
        policy: Option<hellas_rpc::protocol::invocation::InvocationPolicy>,
        options: crate::paid_client::PaidWorkOptions,
        endpoint: iroh::Endpoint,
        settlement_key: hellas_kernel::Secp256k1Signer,
        owner: Arc<crate::client_owner::ClientOwner>,
    ) -> Self {
        Self::observed_paid(None, policy, options, endpoint, settlement_key, owner)
    }
}

/// Open with a saved quote.
pub async fn open_quoted(
    mut options: crate::paid_client::PaidWorkOptions,
    endpoint: iroh::Endpoint,
    settlement_key: hellas_kernel::Secp256k1Signer,
    owner: Arc<crate::client_owner::ClientOwner>,
    job: &crate::job::Job,
    quote: &crate::paid_client::PaidQuote,
) -> std::result::Result<crate::paid_client::PaidWorkSession, crate::paid_client::PaidClientError> {
    options.require_job(job)?;
    let dialer = options.dialer(endpoint);
    crate::paid_client::PaidWorkSession::open_inner(
        options,
        dialer,
        settlement_key,
        owner,
        crate::paid_client::OpenIntent {
            job: Some(Box::new(job.clone())),
            allow_funding: true,
            quote: Some(quote.clone()),
            ..Default::default()
        },
        Default::default(),
        None,
    )
    .await
}

pub struct Daemon {
    pub core: Arc<Core>,
    endpoint: iroh::Endpoint,
}
impl Daemon {
    pub async fn open(
        options: Options,
        document: Document,
        backends: BTreeMap<String, BackendEntry>,
    ) -> Self {
        let core = Core::open_with_backends(options, document, backends)
            .await
            .unwrap();
        let endpoint = core.iroh_endpoints().into_iter().next().unwrap_or_else(|| {
            panic!(
                "no Iroh endpoint available: {:?}",
                core.watch().0.listener_errors
            );
        });
        Self { core, endpoint }
    }
    pub fn node_id(&self) -> iroh::EndpointId {
        self.endpoint.id()
    }
    pub fn bound_sockets(&self) -> Vec<std::net::SocketAddr> {
        self.endpoint.bound_sockets()
    }
    pub fn endpoint(&self) -> &iroh::Endpoint {
        &self.endpoint
    }
    pub fn administration(&self) -> Option<hellas_authority::grant_service::WorkAdministration> {
        self.core.administration()
    }
    pub async fn close_channel(&self, channel: hellas_auth::Digest) -> bool {
        self.core.close_channel(channel).await
    }
    pub async fn shutdown(self) -> Result<()> {
        let result = self.core.shutdown().await;
        self.core.runtime.options.content.close().await;
        self.core.node().close().await;
        result
    }
}

/// Bootstrap fixture authority with the same inputs the daemon will restore.
pub async fn configuration(
    document: &Document,
) -> hellas_authority::model::grant::configuration::NodeConfiguration {
    document.configuration_for_test(&[]).await.unwrap()
}

pub async fn execute_paid(
    context: &commonware_runtime::tokio::Context,
    session: &crate::paid_client::PaidWorkSession,
    job: &crate::job::Job,
    observers: crate::execution::ExecutionObservers,
) -> std::result::Result<crate::execution::Completed, crate::execution::ExecutionError> {
    Ok(crate::execution::run_paid(
        session,
        job,
        &hellas_auth::ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap(),
        (
            context,
            None,
            &crate::execution::stop_on(std::future::pending()),
            observers,
            &Default::default(),
        ),
        None,
    )
    .await?)
}

pub(crate) async fn accepted_job(
    session: &crate::paid_client::PaidWorkSession,
    job: &crate::job::Job,
    signer: &hellas_auth::ProducerSigningKey,
) -> crate::paid_client::PaidDelivery {
    let mut delivery = session.sign_job(job, signer, None).await.unwrap();
    delivery.propose(job).await.unwrap();
    delivery
}

/// Collects one job's answer and does not pay. Nothing else pays for it while
/// the returned value is held.
pub async fn hold_verified_job(
    gateway: &crate::ExecutorGateway,
    route: &str,
    job: &crate::job::Job,
    signer: &hellas_auth::ProducerSigningKey,
) -> impl Drop + use<> {
    let crate::BackendState::Paid(paid) = &gateway.backend(route).unwrap().state else {
        panic!()
    };
    let session = paid.session.lock().unwrap().clone().unwrap();
    let channel = session.managed_channel().unwrap();
    let turn = channel.proposals.lock().await;
    let delivery = accepted_job(&session, job, signer).await;
    let held = channel.carry(delivery.work_id).unwrap();
    drop(turn);
    assert!(delivery.collect(None, None).await.unwrap().payable);
    held
}

/// A standalone payer that the same daemon can resume after restart.
pub async fn payer_endpoint(options: &Options) -> iroh::Endpoint {
    crate::paid_client::bind_paid_endpoint(options.consumer_key())
        .await
        .unwrap()
}
