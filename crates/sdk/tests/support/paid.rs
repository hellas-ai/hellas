//! Shared paid Fetch devnet with a real provider and replaceable light-client URLs.
use commonware_runtime::Clock as _;
use hellas_private::StoreLocation;
use std::sync::Arc;
use std::time::Duration;

use hellas_auth::authority::{self as auth, UnixMillis};
use hellas_auth::test_support::actors::{FRIEND, ROOT};
use hellas_auth::{Digest, ProducerSigningKey};
use hellas_chain::LightClient as _;
use hellas_chain::client::RemoteLightClient;
use hellas_chain::test_support::devnet::{
    Devnet, DevnetConfig, GenesisOwner, OwnerKind, delegate_allocation,
};
use hellas_channel::model::work::PaidChannelPolicy;
use hellas_channel::test_support::enrollment;
use hellas_executor::{BoundHttpRoute, CheckedHttpRequest, HttpTransport};
use hellas_kernel::{Key, Secp256k1Signer};
use hellas_rpc::protocol::invocation::{self as invocation, InvocationPolicy, PreparedInvocation};
use hellas_rpc::{Assurance, Retention};
use hellas_sdk::paid_client::PaidWorkOptions;
use hellas_sdk::work_config::WorkConfig;
use hellas_sdk::{NodeIdentity, RootProver};
use hellas_store::content::{LocalStore, MemoryStore, Reservations, Scope};

// Paid fixtures dial explicit addresses, including the reserved provider
// that advertises Work before its daemon starts.
pub async fn bind_paid_endpoint(
    key: iroh::SecretKey,
) -> Result<iroh::Endpoint, iroh::endpoint::BindError> {
    use hellas_rpc::services::{work::Work, work_setup::WorkSetup};
    use hellas_wire::ServiceMarker as _;

    iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(key)
        .alpns(vec![
            WorkSetup::ALPN.as_bytes().to_vec(),
            Work::ALPN.as_bytes().to_vec(),
        ])
        .bind()
        .await
}

pub async fn fresh_client_content(root: &std::path::Path) -> hellas_store::content::DiskStore {
    assert!(
        !root.join("content").exists(),
        "this fixture has no prior client obligations"
    );
    let content = hellas_channel::test_support::channel::content_store(root).await;
    content.finish_recovery().await.unwrap();
    content
}

pub fn empty_content() -> (LocalStore, Scope) {
    (
        LocalStore::Memory(MemoryStore::new(Reservations::ram(
            hellas_channel::content::DEFAULT_MAX_STAGING_BYTES,
        ))),
        Scope::Owner,
    )
}

/// The job's flat price.
pub const PRICE: u64 = 10;
/// The exact split funding one client channel.
pub const CLIENT_FUNDING: u64 = 201;
/// The provider's genesis allocation, distinct from its job earnings.
pub const PROVIDER_PRINCIPAL: u64 = 12;
/// One over half the funding.
pub const CLIENT_DEPOSIT: u64 = 101;
/// Finalized blocks in an automatic channel's admission horizon.
pub const CHANNEL_LIFETIME: u64 = 200;
pub const OFFLINE_OWNER: GenesisOwner = GenesisOwner {
    kind: OwnerKind::Native,
    secret_scalar: [0x18; 32],
    balance: 1,
};
/// One signed HTTP request to the shared resource, exactly as serde writes
/// it. Its body is `{"model":"fixture","input":"sdk-paid-e2e","max_output_tokens":8}`.
pub const BODY: &[u8] = br#"{"url":"https://api.openai.com/v1/responses","method":"POST","headers":[],"body_base64":"eyJtb2RlbCI6ImZpeHR1cmUiLCJpbnB1dCI6InNkay1wYWlkLWUyZSIsIm1heF9vdXRwdXRfdG9rZW5zIjo4fQ==","tls":{"roots":{"mode":"web_pki"},"spki_sha256":[]},"max_response_bytes":4096}"#;

/// The provider's genesis owner: the `ROOT` actor's passkey, which owns
/// its node authority.
pub const PROVIDER_OWNER: GenesisOwner = GenesisOwner {
    kind: OwnerKind::Passkey,
    secret_scalar: [0x11; 32],
    balance: PROVIDER_PRINCIPAL,
};
/// The client's genesis owner: the `FRIEND` actor's passkey.
pub const CLIENT_OWNER: GenesisOwner = GenesisOwner {
    kind: OwnerKind::Passkey,
    secret_scalar: [0x13; 32],
    balance: 3 * CLIENT_FUNDING,
};

pub fn client_producer() -> ProducerSigningKey {
    ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap()
}

pub fn buyer_owner(
    approvals: Arc<Approvals>,
    chain: &hellas_chain::chain_dir::ChainDir,
) -> Arc<hellas_sdk::client_owner::ClientOwner> {
    Arc::new(
        hellas_sdk::client_owner::ClientOwner::new(
            approvals,
            client_settlement().party_key(),
            chain,
        )
        .unwrap(),
    )
}

pub fn client_settlement() -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([0x21; 32]).unwrap()
}

pub fn provider_identity() -> NodeIdentity {
    NodeIdentity::from_secret_bytes(iroh::SecretKey::generate().to_bytes(), [2; 32]).unwrap()
}

pub fn provider_settlement() -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([2; 32]).unwrap()
}

pub fn provider_enrollment(identity: &NodeIdentity) -> hellas_rpc::ProviderEnrollmentBundle {
    enrollment(
        &ProducerSigningKey::from_secret_bytes([1; 32]).unwrap(),
        &ProducerSigningKey::from_secret_bytes([2; 32]).unwrap(),
        *identity.transport_key().public().as_bytes(),
        [3; 32],
    )
}

/// The provider's one upstream, which its paid offer sells: the OpenAI
/// Responses path priced per request, or an HTTP upstream with its own
/// operations.
pub fn upstream(
    http: Option<&hellas_sdk::daemon_config::Backend>,
) -> hellas_sdk::daemon_config::Backend {
    use hellas_sdk::daemon_config::{BackendKind, Upstream};
    if let Some(http) = http {
        return http.clone();
    }
    let origin = "https://api.openai.com";
    let mut operation =
        hellas_fetch::resource::Operation::plain("POST", "/v1/responses", 4096, &[]);
    operation.max_response_bytes = 4096;
    operation.replace = vec!["authorization".into()];
    hellas_sdk::daemon_config::Backend {
        max_in_flight: std::num::NonZeroUsize::MIN,
        kind: BackendKind::Fetch {
            service: "openai".into(),
            method: "responses".into(),
            upstream: Upstream::Http {
                allowed_hosts: vec!["api.openai.com".into()],
                silence_timeout_seconds: None,
                plain_http_hosts: vec![],
                allow_private_addresses: false,
                credentials: vec![hellas_providers::HttpCredentialConfig {
                    trust_roots: hellas_fetch::HttpTrustRoots::WebPki,
                    origin: origin.into(),
                    header_name: "authorization".into(),
                    source: hellas_providers::HttpSecretConfig::bearer("fixture-key".into()),
                }],
                resource: Some(hellas_fetch::HttpResource {
                    origin: origin.into(),
                    tls: Some(hellas_fetch::HttpTls {
                        roots: hellas_fetch::HttpTrustRoots::WebPki,
                        spki_sha256: vec![],
                    }),
                    operations: vec![operation],
                }),
            },
        },
    }
}

/// The resource a paid offer names: its upstream's operations.
pub fn shared_resource(
    backend: &hellas_sdk::daemon_config::Backend,
) -> hellas_sdk::daemon_config::Resource {
    use hellas_sdk::daemon_config::{BackendKind, Resource, ResourceKind, Upstream};
    let BackendKind::Fetch {
        upstream: Upstream::Http {
            resource: Some(http),
            ..
        },
        ..
    } = &backend.kind
    else {
        panic!("an upstream with operations")
    };
    let mut resource = Resource::new(
        "shared".into(),
        "fetch".into(),
        ResourceKind::Http { http: http.clone() },
    );
    resource.max_job_millis = std::num::NonZeroU64::new(5000).unwrap();
    resource
}

/// The invocation policy a paid offer for the shared resource signs.
pub fn paid_terms(http: Option<&hellas_sdk::daemon_config::Backend>) -> InvocationPolicy {
    let backend = upstream(http);
    shared_resource(&backend)
        .fetch_policy(&backend)
        .unwrap()
        .invocation_policy
}

pub fn shared_http_target() -> hellas_rpc::fetch::FetchTarget {
    hellas_rpc::fetch::FetchTarget::Resource {
        resource: shared_resource(&upstream(None)).resource,
        operation: 0,
    }
}

pub fn work_policy() -> InvocationPolicy {
    paid_terms(None)
}

pub fn work_config(devnet: &Devnet, journal_root: std::path::PathBuf) -> WorkConfig {
    WorkConfig::from_chain_dir(devnet.chain_dir(&journal_root, 0)).unwrap()
}

pub fn paid_policy() -> hellas_channel::model::paid_policy::PaidPolicy {
    use hellas_channel::model::paid_policy::{OneWayTerms, Stake};
    let [a, b] = OneWayTerms {
        price: PRICE,
        jobs: (CLIENT_FUNDING - CLIENT_DEPOSIT) / PRICE,
        buyer: Stake {
            deposit: CLIENT_DEPOSIT,
            understate: CLIENT_DEPOSIT,
            miss: 0,
        },
        provider: Stake::default(),
        violation: 0,
    }
    .sides()
    .unwrap();
    hellas_channel::model::paid_policy::PaidPolicy {
        timing: hellas_kernel::ChannelTiming {
            admission: 16,
            dispatch: 4,
            delivery: 60,
            grace: 32,
            response: 12,
            filing: 0,
            evidence: 0,
        }
        .into(),
        channel_policy: PaidChannelPolicy::one_way(40, 40),
        invocation_policy: work_policy(),
        fixed_price: PRICE,
        offers: hellas_channel::model::paid_policy::OfferPolicy {
            fee_payer: OneWayTerms::FEE_PAYER,
            a,
            b,
            channel_lifetime_blocks: CHANNEL_LIFETIME,
            max_open_offers: 2,
            // The fixture chain seals far faster than a watcher polls.
            min_response_wait_ms: 0,
            redelegate_payout: true,
        },
    }
}

pub async fn start_provider(
    root: &std::path::Path,
    config: WorkConfig,
    identity: &NodeIdentity,
) -> (
    hellas_sdk::daemon::testing::Daemon,
    PausedFetch,
    hellas_store::content::DiskStore,
) {
    start_provider_for(root, config, identity, None, None).await
}

pub async fn start_provider_for(
    root: &std::path::Path,
    config: WorkConfig,
    identity: &NodeIdentity,
    http: Option<hellas_sdk::daemon_config::Backend>,
    endpoint: Option<iroh::Endpoint>,
) -> (
    hellas_sdk::daemon::testing::Daemon,
    PausedFetch,
    hellas_store::content::DiskStore,
) {
    let paused = PausedFetch::default();
    let content =
        hellas_channel::test_support::channel::content_store(&root.join("provider-state")).await;
    let location = StoreLocation::for_test(&root.join("provider-state"));
    use hellas_sdk::daemon_config::{Document, Listener};
    let signer = Arc::new(identity.node_key().clone());
    let enrollment = provider_enrollment(identity);
    let store = hellas_authority::work_store::grant::NodeStore::open(
        &location.child("provider").child("authority"),
        hellas_authority::model::grant::grant_network(),
        Some(enrollment.clone()),
        hellas_channel::test_support::now(),
    )
    .await
    .unwrap();
    let node = hellas_authority::node::NodeCoordinator::new(
        store,
        hellas_channel::test_support::context(),
    );
    let backend = upstream(http.as_ref());
    let document = Document {
        listeners: [(
            "work".into(),
            Listener::Iroh {
                chain: None,
                port: 0,
                backends: vec!["fetch".into()],
            },
        )]
        .into(),
        resources: vec![shared_resource(&backend)],
        backends: [("fetch".into(), backend)].into(),
        ..Default::default()
    };
    let context = hellas_channel::test_support::context();
    let native = if let Some(http) = http {
        http.open_fetch(signer.clone(), context).await.unwrap()
    } else {
        let route = BoundHttpRoute::new("openai", "responses", Arc::new(paused.clone())).unwrap();
        let mut executor = hellas_executor::ExecutorSpawnConfig::new(signer.clone(), Some(route));
        executor.fetch_max_in_flight = 1;
        executor.fetch_queue_capacity = 1;
        let execution = hellas_executor::Executor::spawn_configured(executor, context)
            .await
            .unwrap();
        hellas_sdk::node::Target::fetch_from_parts(execution, work_policy())
    };
    let backend = hellas_sdk::BackendEntry {
        target: Ok(native),
        evaluator: None,
        max_in_flight: std::num::NonZeroUsize::MIN,
    };
    let configuration = hellas_sdk::daemon::testing::configuration(&document).await;
    let (echo, secrets) = document.redacted();
    let endpoint = match endpoint {
        Some(endpoint) => endpoint,
        None => bind_paid_endpoint(identity.transport_key()).await.unwrap(),
    };
    let provider = hellas_sdk::daemon::testing::Daemon::open(
        hellas_sdk::daemon::Options {
            discovery: false,
            endpoint: Some(endpoint),
            remote_control: Default::default(),
            request_timeouts: Default::default(),
            context: hellas_channel::test_support::context(),
            prover: Some(Arc::new(SoftwareRoot)),
            home: location,
            signer,
            transport: identity.transport_key(),
            settlement: Secp256k1Signer::from_secret_scalar(identity.node_secret_bytes()).unwrap(),
            owner: None,
            chain: config.chain.clone(),
            node,
            content: content.clone(),
        },
        document,
        [("fetch".into(), backend)].into(),
    )
    .await;
    // The authority holds the shared resource the paid offer names.
    let node = provider.administration().unwrap().node();
    if node.configuration().await.unwrap().is_none() {
        node.configure_startup(
            hellas_authority::model::grant::configuration::ConfigurationDocument {
                revision: hellas_admission::Revision(0),
                document: serde_json::to_string(&echo).unwrap(),
                secrets,
            },
            &configuration,
        )
        .await
        .unwrap();
    }
    (provider, paused, content)
}

pub fn addresses(provider: &hellas_sdk::daemon::testing::Daemon) -> Vec<std::net::SocketAddr> {
    provider
        .bound_sockets()
        .into_iter()
        .filter(std::net::SocketAddr::is_ipv4)
        .map(|mut a| {
            a.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
            a
        })
        .collect()
}

#[derive(Default)]
pub struct Approvals(
    pub std::sync::Mutex<Vec<Digest>>,
    pub tokio::sync::Notify,
    pub std::sync::atomic::AtomicBool,
);
#[async_trait::async_trait]
impl hellas_authority::authenticator::Authenticator for Approvals {
    fn public_key(
        &self,
    ) -> Result<hellas_authority::authenticator::PublicKey, auth::AuthorityError> {
        hellas_authority::authenticator::Authenticator::public_key(&FRIEND.passkey())
    }
    async fn assert(
        &self,
        challenge: Digest,
    ) -> Result<auth::PasskeyAssertion, auth::AuthorityError> {
        if self.2.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(auth::AuthorityError::Denied);
        }
        self.0.lock().unwrap().push(challenge);
        self.1.notify_one();
        hellas_authority::authenticator::Authenticator::assert(&FRIEND.passkey(), challenge).await
    }
}

/// The upstream: one fixed response, which a test can fail or hold back.
#[derive(Clone, Default)]
pub struct PausedFetch {
    calls: Arc<std::sync::atomic::AtomicUsize>,
    pub pause: Arc<std::sync::atomic::AtomicBool>,
    pub fail: Arc<std::sync::atomic::AtomicBool>,
    pub started: Arc<tokio::sync::Notify>,
    pub release: Arc<tokio::sync::Notify>,
}
impl HttpTransport for PausedFetch {
    fn run(&self, request: CheckedHttpRequest) -> hellas_executor::FetchProviderFuture<'_> {
        use std::sync::atomic::Ordering::SeqCst;
        Box::pin(async move {
            if self.fail.swap(false, SeqCst) {
                return Err(hellas_executor::FetchProviderError::failed(
                    "upstream unavailable",
                ));
            }
            assert_eq!(serde_json::to_vec(request.http()).unwrap(), BODY);
            self.calls.fetch_add(1, SeqCst);
            if self.pause.load(SeqCst) {
                self.started.notify_one();
                self.release.notified().await;
            }
            Ok(hellas_executor::FetchProviderResponse {
                head: hellas_executor::HttpResponseHead {
                    framing: hellas_rpc::output::HttpFraming::Length,
                    dropped_non_ascii: false,
                    status: 200,
                    headers: vec![],
                },
                stream: Box::pin(futures::stream::iter([Ok(b"paid-output".to_vec())])),
            })
        })
    }
}
impl PausedFetch {
    pub fn resume(&self) {
        self.pause.store(false, std::sync::atomic::Ordering::SeqCst);
        self.release.notify_one();
    }

    pub fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

struct SoftwareRoot;
impl RootProver for SoftwareRoot {
    fn prove_statement<'a>(&'a self, _: &'a [u8]) -> hellas_attestation::RootProofFuture<'a> {
        Box::pin(async move { panic!("the software enrollment is already signed") })
    }
    fn prove_open_binding<'a>(&'a self, _: Digest) -> hellas_attestation::RootProofFuture<'a> {
        Box::pin(async move { panic!("a software Open is signed by the producer key") })
    }
}

/// Drives `work` to completion while sealing a block every `period`, as
/// a live proposer would.
pub async fn sealing_while<T>(
    devnet: &mut Devnet,
    period: Duration,
    work: impl std::future::Future<Output = T>,
) -> T {
    {
        tokio::pin!(work);
        loop {
            tokio::select! {
                output = &mut work => return output,
                () = hellas_channel::test_support::context().sleep(period) => {},
            }
            let seal = devnet.seal();
            tokio::pin!(seal);
            tokio::select! {
                output = &mut work => {
                    // Sealing mutates the validators across awaits. Finish its
                    // commit before handing the caller a stable finalized tip.
                    seal.await;
                    return output;
                },
                _ = &mut seal => {},
            }
        }
    }
}

// The devnet heartbeat certifies idle heights. Seal extra blocks only for pending transactions.
pub async fn include_submissions<T>(
    devnet: &mut Devnet,
    work: impl std::future::Future<Output = T>,
) -> T {
    tokio::pin!(work);
    loop {
        tokio::select! {
            result = &mut work => return result,
            () = async {
                while !devnet.has_pending_transactions().await {
                    hellas_channel::test_support::context().sleep(Duration::from_millis(100)).await;
                }
            } => {}
        }
        // Keep driving `work` while the block seals. A call it has already
        // opened must still send its request: a validator ends a request
        // whose body has not arrived within its receive budget.
        let seal = devnet.seal();
        tokio::pin!(seal);
        tokio::select! {
            result = &mut work => {
                // Finish the commit before handing back a stable tip.
                seal.await;
                return result;
            },
            _ = &mut seal => {},
        }
    }
}

pub async fn client_reshapes(devnet: &Devnet) -> Vec<hellas_kernel::Reshape> {
    let mut found = Vec::new();
    let chain = devnet.validator_light_client(0);
    for height in 1..=devnet.height() {
        let block = chain
            .get_finalized_block(hellas_chain::FinalizedBlockQuery::Height(height))
            .await
            .unwrap()
            .unwrap();
        for tx in hellas_chain::FinalizedBlockView::decode(&block)
            .unwrap()
            .txs()
        {
            if let hellas_chain::domain::Transaction::Kernel(hellas_kernel::Tx::Owner(reshape)) = tx
                && reshape.outputs().as_slice()[0].owner() == CLIENT_OWNER.key().into_kernel()
            {
                found.push(reshape.clone());
            }
        }
    }
    found
}

pub struct PaidScenario<Q, R> {
    pub identity: NodeIdentity,
    pub admin_secret: auth::CredentialSecret,
    pub root: tempfile::TempDir,
    pub devnet: Devnet,
    /// The devnet's own executing node, which tests read the chain through;
    /// the provider itself reads by proof.
    pub provider_node: hellas_chain::node::FullNode,
    pub provider: hellas_sdk::daemon::testing::Daemon,
    pub upstream: PausedFetch,
    pub provider_content: hellas_store::content::DiskStore,
    pub relays: R,
    pub approvals: Arc<Approvals>,
    pub owner: Arc<hellas_sdk::client_owner::ClientOwner>,
    pub client_home: std::path::PathBuf,
    pub client_transport: iroh::SecretKey,
    pub endpoint: iroh::Endpoint,
    pub provider_config: WorkConfig,
    pub options: PaidWorkOptions,
    pub prepared_input: PreparedInvocation,
    pub quote: Q,
}

/// The same buyer for the gateway and the short-lived funding tests.
pub fn buyer_gateway(
    policy: InvocationPolicy,
    options: &PaidWorkOptions,
    endpoint: iroh::Endpoint,
    owner: Arc<hellas_sdk::client_owner::ClientOwner>,
    permits: usize,
) -> Arc<hellas_sdk::ExecutorGateway> {
    let target = hellas_sdk::node::Target::resident_from_parts(
        Some(policy),
        options.clone(),
        endpoint,
        client_settlement(),
        owner,
    );
    let entry = hellas_sdk::BackendEntry {
        target: Ok(target),
        evaluator: None,
        max_in_flight: std::num::NonZeroUsize::new(permits).unwrap(),
    };
    hellas_sdk::ExecutorGateway::new(
        [("test".into(), entry)].into(),
        Arc::new(client_producer()),
        hellas_channel::test_support::context(),
    )
}

pub fn buyer_fetch(
    gateway: &hellas_sdk::ExecutorGateway,
    method: &str,
    body: &[u8],
) -> hellas_gateway::WorkFetchStream {
    use hellas_gateway::{WorkExecutionBackend as _, WorkFetchRequest, jobs};
    let job = gateway
        .jobs
        .admit(&jobs::Request {
            origin: jobs::Origin::Local,
            method: "POST".into(),
            path: "/v1/responses".into(),
        })
        .unwrap();
    gateway
        .fetch(
            "test",
            job,
            WorkFetchRequest {
                service: "openai".into(),
                method: method.into(),
                body: body.to_vec(),
            },
        )
        .unwrap()
}

pub async fn scenario<Q, R>(
    runtime: commonware_runtime::tokio::Context,
    http: Option<hellas_sdk::daemon_config::Backend>,
    heartbeat: bool,
    validators: impl AsyncFnOnce(&Devnet) -> (R, Vec<String>),
    discover: impl AsyncFnOnce(
        &PaidWorkOptions,
        &iroh::Endpoint,
        Arc<hellas_sdk::client_owner::ClientOwner>,
        &Approvals,
    ) -> Q,
) -> PaidScenario<Q, R> {
    let mut policy = paid_policy();
    if http.is_some() {
        policy.invocation_policy = paid_terms(http.as_ref());
    }
    let root = tempfile::tempdir().unwrap();
    let identity = provider_identity();
    let now = UnixMillis(1);
    // The genesis owners are the actors whose passkeys own the two
    // node authorities.
    for (owner, actor) in [(PROVIDER_OWNER, ROOT), (CLIENT_OWNER, FRIEND)] {
        assert_eq!(
            owner.key().into_kernel(),
            Key::from_bytes(*actor.principal().as_bytes())
        );
    }
    let mut devnet = Devnet::start(
        runtime,
        DevnetConfig {
            name: "sdk_paid_e2e",
            owners: vec![PROVIDER_OWNER, CLIENT_OWNER, OFFLINE_OWNER],
            full_nodes: 1,
        },
    )
    .await;
    let provider_node = devnet.full_node(0).clone();

    // Submit the provider delegation through a validator URL from a client with no node.
    let first_timestamp = devnet.seal().await.timestamp();
    let (provider_funding, _) = delegate_allocation(
        devnet.allocations(),
        &PROVIDER_OWNER,
        provider_settlement().party_key().into(),
    );
    let profile = devnet.profile(0);
    let verifier = std::sync::Arc::new(
        hellas_chain::proof_verify::ProofVerifier::for_profile(&profile).unwrap(),
    );
    let submitter = RemoteLightClient::connect(devnet.light_client_url(2), verifier)
        .await
        .unwrap();
    assert_eq!(
        submitter.submit_tx(provider_funding).await.unwrap(),
        hellas_chain::SubmitTxOutcome::Enqueued
    );
    if heartbeat {
        // A paid quote with a response wait needs two measured block intervals.
        // Seed three certificates before the idle producer can race the fixture.
        devnet.seal_at(first_timestamp + 100).await;
        devnet.seal_at(first_timestamp + 200).await;
        devnet.keep_certifying();
    }

    // The owner stores standing policy once; no client route or channel exists.
    let location = StoreLocation::for_test(&root.path().join("provider-state"));
    let (store, secret) =
        hellas_authority::test_support::common_node::bootstrap_node_with_credential(
            &location.child("provider").child("authority"),
            hellas_authority::model::grant::grant_network(),
            Some(provider_enrollment(&identity)),
            now,
        )
        .await
        .unwrap();
    drop(store);
    let config = work_config(&devnet, root.path().join("provider-journal"));
    let (relays, urls) = validators(&devnet).await;
    let (provider, upstream, provider_content) =
        start_provider_for(root.path(), config.clone(), &identity, http, None).await;
    use hellas_authority::{
        model::grant::admin::WorkControlCommand::SetPaidPolicy,
        work_store::grant::NodeStoreError::Authority,
    };
    let admin = provider.administration().unwrap();
    let authority = admin.node();
    let caller = hellas_authority::test_support::session(&authority, &secret).await;
    let set = |caller, revision| {
        admin.execute(
            caller,
            auth::GrantId([0; 16]),
            SetPaidPolicy {
                expected_revision: hellas_admission::Revision(revision),
                policy: Box::new(policy.clone()),
            },
        )
    };
    set(&caller, 0).await.unwrap();
    assert_eq!(
        authority.paid_policy().await.unwrap().unwrap().policy,
        policy
    );
    assert!(matches!(
        set(&caller, 0).await,
        Err(Authority(auth::AuthorityError::Revision))
    ));
    let daily = authority
        .authenticate_session(
            &secret,
            hellas_authority::node::SessionKey::Node(&ROOT.node_key()),
        )
        .await
        .unwrap();
    assert!(matches!(
        set(&daily, 1).await,
        Err(Authority(auth::AuthorityError::StepUp))
    ));
    drop(authority);
    let client_transport = iroh::SecretKey::generate();
    let provider_addrs = addresses(&provider);

    // The client: one job, paid, then settled.
    let client_producer = client_producer();
    let events = hellas_rpc::fetch::build_input_events_with_retention(
        shared_http_target(),
        "openai",
        "responses",
        BODY,
        hellas_rpc::FetchContract::http().unwrap().manifest_id(),
        Assurance::ProducerSigned,
        &client_producer,
        Retention::Ephemeral,
    )
    .unwrap();
    let prepared_input = invocation::fetch::prepare(
        &events,
        &hellas_rpc::FetchContract::http().unwrap(),
        ProducerSigningKey::from_secret_bytes([2; 32])
            .unwrap()
            .public_key(),
        work_policy().canonical_bytes().unwrap(),
        [0; 32],
    )
    .unwrap();
    let client_home = root.path().join("requester");
    let mut client_config = config.clone();
    client_config.chain = devnet.chain_dir(&client_home, 0);
    client_config.chain = client_config.chain.with_validators(urls).unwrap();
    let provider_address =
        hellas_sdk::client::ProviderAddress::of(&provider_enrollment(&identity)).unwrap();
    let options = PaidWorkOptions {
        content: fresh_client_content(&root.path().join("client-store")).await,
        config: client_config,
        provider: provider_address,
        provider_addrs,
        assurance: Assurance::ProducerSigned,
        apple_policy: Default::default(),
        expected_price: PRICE,
        acceptance: hellas_channel::model::acceptance::TermsAcceptance {
            // The fixture chain seals far faster than a watcher polls.
            min_response_wait: std::time::Duration::ZERO,
            max_deposit: CLIENT_DEPOSIT,
            ..Default::default()
        },
        timeout: Some(Duration::from_secs(120)),
        context: std::sync::Arc::new(hellas_channel::test_support::context()),
    };
    let approvals = Arc::new(Approvals::default());
    let owner = buyer_owner(approvals.clone(), &options.config.chain);
    let endpoint = bind_paid_endpoint(client_transport.clone()).await.unwrap();
    assert!(!options.journal_root().exists());
    let quote = discover(&options, &endpoint, owner.clone(), &approvals).await;
    PaidScenario {
        identity,
        admin_secret: secret,
        root,
        devnet,
        provider_node,
        provider,
        upstream,
        provider_content,
        relays,
        approvals,
        owner,
        client_home,
        client_transport,
        endpoint,
        provider_config: config,
        options,
        prepared_input,
        quote,
    }
}

/// Inspect the buyer's database independently. A missing wallet must not be initialized here.
pub async fn buyer_wallet(chain: &hellas_chain::chain_dir::ChainDir) -> sqlx::SqliteConnection {
    use sqlx::Connection as _;
    let path = chain
        .client()
        .child("owners")
        .child(format!(
            "{}-{}",
            hex::encode(FRIEND.principal().as_bytes()),
            hex::encode(client_settlement().party_key().to_bytes())
        ))
        .join("wallet.sqlite");
    sqlx::SqliteConnection::connect_with(&sqlx::sqlite::SqliteConnectOptions::new().filename(path))
        .await
        .unwrap()
}
