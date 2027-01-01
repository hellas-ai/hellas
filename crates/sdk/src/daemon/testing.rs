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

/// Stop the payer after acceptance, with another proposal still unanswered.
pub async fn interrupt_jobs(
    gateway: &crate::ExecutorGateway,
    route: &str,
    job: &crate::job::Job,
    signer: &hellas_auth::ProducerSigningKey,
) {
    let crate::BackendState::Paid(paid) = &gateway.backend(route).unwrap().state else {
        panic!()
    };
    let session = paid.session.lock().unwrap().clone().unwrap();
    let channel = session.managed_channel().unwrap();
    let _exchange = channel.exchanges.lock().await;
    session
        .propose_job(job, signer, &Default::default(), None)
        .await
        .unwrap();
    let (_, prepared_input) = crate::transact::prepare(&session, job, signer, false, None)
        .await
        .unwrap();
    session
        .worker()
        .payer()
        .propose(
            &hellas_channel::work::JobProposal { prepared_input },
            &job.content(),
            None,
        )
        .await
        .unwrap();
}

/// Keep a verified delivery in flight until the simulated crash.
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
    let exchange = channel.exchanges.lock().await;
    let delivery = session
        .propose_job(job, signer, &Default::default(), None)
        .await
        .unwrap();
    let held = channel.carry(delivery.work_id).unwrap();
    drop(exchange);
    assert!(delivery.collect(None, None, None).await.unwrap().payable);
    held
}

/// A standalone payer that the same daemon can resume after restart.
pub async fn payer_endpoint(options: &Options) -> iroh::Endpoint {
    crate::paid_client::bind_paid_endpoint(options.consumer_key())
        .await
        .unwrap()
}
