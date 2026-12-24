//! One paid Fetch job through the SDK, against the six-validator devnet.
//!
//! The provider creates its offer over RPC under its owner-approved policy; the client runs `transact`, then settles
//! through a recovered `PaidWorkSession`.
//! Both parties hold genesis allocations owned by software passkeys and
//! authenticate remote reads; only the provider runs a full node. The devnet
//! produces signed source history and the upstream HTTP response is a fixture.
//! Money is read back from the finalized source state and the real executing node.

use hellas_private::StoreLocation;
// The executor re-executes this binary as its Catena compile child.
#[ctor::ctor(unsafe)]
fn catena_child() {
    if hellas_executor::child_main().unwrap() {
        std::process::exit(0);
    }
}

#[cfg(target_os = "linux")]
#[path = "paid_e2e/automatic.rs"]
mod automatic;
#[path = "paid_e2e/budget.rs"]
mod budget;
#[path = "paid_e2e/gateway.rs"]
mod gateway;
#[path = "native_execution/grant.rs"]
mod grant;
#[path = "paid_e2e/http_bounds.rs"]
mod http_bounds;
#[path = "paid_e2e/http_fixture.rs"]
mod http_fixture;
#[path = "paid_e2e/remote.rs"]
mod remote;
#[path = "paid_e2e/settlement.rs"]
mod settlement_recovery;
#[path = "paid_e2e/speech.rs"]
mod speech;
#[path = "paid_e2e/tracked.rs"]
mod tracked;

use commonware_runtime::Clock as _;
use std::sync::Arc;
use std::time::Duration;

use hellas_auth::authority::{self as auth, UnixMillis};
use hellas_auth::test_support::actors::{FRIEND, ROOT};
use hellas_auth::{Digest, ProducerSigningKey};
use hellas_chain::client::RemoteLightClient;
use hellas_chain::domain::SettlementKey;
use hellas_chain::test_support::devnet::{
    Devnet, DevnetConfig, GenesisOwner, OwnerKind, delegate_allocation, run,
};
use hellas_chain::{FinalizedWorkView as _, LightClient as _};
use hellas_channel::model::work::PaidChannelPolicy;
use hellas_channel::test_support::{HANG_GUARD, enrollment};
use hellas_executor::{
    FetchAdaptorError, FetchAdaptorFactory, FetchAdaptorSession, FetchCall, FetchProjector,
    MockFetchProvider, PreparedFetchRequest, ProjectedFetch,
};
use hellas_kernel::{CoinId, Key, Secp256k1Signer};
use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent, OutputEvent};
use hellas_rpc::protocol::invocation::{self as invocation, InvocationPolicy, PreparedInvocation};
use hellas_rpc::{Assurance, ContentId, Retention};
use hellas_sdk::paid_client::{
    PaidWorkOptions, PaidWorkSession, SessionFundingOptions, SessionOpenMode,
};
use hellas_sdk::work_config::WorkConfig;
use hellas_sdk::{FetchRoute, FetchRouteEntry, FetchRouteRegistry, NodeIdentity, RootProver};
use hellas_store::content::{LocalStore, MemoryStore, Reservations, Scope};

// Paid fixtures dial explicit addresses, including the reserved provider
// that advertises Work before its daemon starts.
async fn bind_paid_endpoint(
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

async fn fresh_client_content(root: &std::path::Path) -> hellas_store::content::DiskStore {
    assert!(
        !root.join("content").exists(),
        "this fixture has no prior client obligations"
    );
    let content = hellas_channel::test_support::channel::content_store(root).await;
    content.finish_recovery().await.unwrap();
    content
}

fn empty_content() -> (LocalStore, Scope) {
    (
        LocalStore::Memory(MemoryStore::new(Reservations::ram(
            hellas_channel::content::DEFAULT_MAX_STAGING_BYTES,
        ))),
        Scope::Owner,
    )
}
async fn source_content(objects: impl IntoIterator<Item = Vec<u8>>) -> (LocalStore, Scope) {
    let (store, scope) = empty_content();
    for bytes in objects {
        hellas_channel::content::upload_object(&store, &bytes)
            .await
            .unwrap();
    }
    (store, scope)
}

/// The job's flat price.
const PRICE: u64 = 10;
/// The client's genesis allocation, all of which funds the edge.
const CLIENT_FUNDING: u64 = 201;
/// The provider's genesis allocation, distinct from its job earnings.
const PROVIDER_PRINCIPAL: u64 = 12;
/// One over half the funding.
const CLIENT_DEPOSIT: u64 = 101;
/// Finalized blocks in an automatic channel's admission horizon.
const CHANNEL_LIFETIME: u64 = 200;
/// Prevent synthetic block production from exhausting a live job's admission window.
const PAID_JOB_SEAL_PERIOD: Duration = Duration::from_secs(1);
const OFFLINE_OWNER: GenesisOwner = GenesisOwner {
    kind: OwnerKind::Native,
    secret_scalar: [0x18; 32],
    balance: 1,
};
/// One signed HTTP request to the shared resource, exactly as serde writes
/// it. Its body is `{"model":"fixture","input":"sdk-paid-e2e","max_output_tokens":8}`.
const BODY: &[u8] = br#"{"url":"https://api.openai.com/v1/responses","method":"POST","headers":[],"body_base64":"eyJtb2RlbCI6ImZpeHR1cmUiLCJpbnB1dCI6InNkay1wYWlkLWUyZSIsIm1heF9vdXRwdXRfdG9rZW5zIjo4fQ==","tls":{"roots":{"mode":"web_pki"},"spki_sha256":[]},"max_response_bytes":4096}"#;

/// The provider's genesis owner: the `ROOT` actor's passkey, which owns
/// its node authority.
const PROVIDER_OWNER: GenesisOwner = GenesisOwner {
    kind: OwnerKind::Passkey,
    secret_scalar: [0x11; 32],
    balance: PROVIDER_PRINCIPAL,
};
/// The client's genesis owner: the `FRIEND` actor's passkey.
const CLIENT_OWNER: GenesisOwner = GenesisOwner {
    kind: OwnerKind::Passkey,
    secret_scalar: [0x13; 32],
    balance: 3 * CLIENT_FUNDING,
};

/// The one lifecycle without a delivery callback: the test reports.
#[expect(
    clippy::result_large_err,
    reason = "tests match the SDK's own error type"
)]
async fn execute(
    mut session: hellas_sdk::execution::ExecutionSession<'_>,
    input: hellas_sdk::job::JobInput,
    terms: hellas_sdk::execution::ExecutionTerms,
    signer: &ProducerSigningKey,
    observers: hellas_sdk::execution::ExecutionObservers,
    attempt: Option<&mut hellas_sdk::execution::ExecutionAttempt>,
) -> Result<hellas_sdk::execution::Completed, hellas_sdk::execution::ExecutionError> {
    Ok(session
        .run(
            &hellas_sdk::WorkRequest::Job(input, Default::default()),
            terms,
            signer,
            hellas_sdk::execution::Controls {
                observers,
                ..Default::default()
            },
            attempt,
        )
        .await?)
}

/// Open a paid channel for a tracked attempt through the shared opener.
#[expect(
    clippy::result_large_err,
    reason = "tests match the SDK's own error type"
)]
async fn open_attempt(
    attempt: &mut hellas_sdk::execution::ExecutionAttempt,
    input: &hellas_sdk::job::JobInput,
    options: PaidWorkOptions,
    endpoint: iroh::Endpoint,
    settlement_key: Secp256k1Signer,
    owner: Arc<hellas_sdk::client_owner::ClientOwner>,
    funding: hellas_sdk::paid_client::SessionFundingOptions,
) -> Result<PaidWorkSession, hellas_sdk::execution::ExecutionError> {
    let job = hellas_sdk::job::Job::from_input(options.expected_price, input.clone())?;
    hellas_sdk::execution::open_paid_session(
        options,
        endpoint,
        settlement_key,
        owner,
        funding,
        hellas_sdk::execution::PaidOpen::Attempt(&job, attempt),
        None,
    )
    .await
}

fn client_settlement() -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([0x21; 32]).unwrap()
}

fn provider_identity() -> NodeIdentity {
    NodeIdentity::from_secret_bytes(iroh::SecretKey::generate().to_bytes(), [2; 32]).unwrap()
}

fn provider_settlement() -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([2; 32]).unwrap()
}

fn provider_enrollment(identity: &NodeIdentity) -> hellas_rpc::ProviderEnrollmentBundle {
    enrollment(
        &ProducerSigningKey::from_secret_bytes([1; 32]).unwrap(),
        &ProducerSigningKey::from_secret_bytes([2; 32]).unwrap(),
        *identity.transport_key().public().as_bytes(),
        [3; 32],
    )
}

/// The same options with fresh funding limited to `max_funding`; zero only
/// reopens a retained channel.
fn capped(options: &PaidWorkOptions, max_funding: u64) -> PaidWorkOptions {
    let mut options = options.clone();
    options.acceptance.max_funding =
        hellas_channel::model::acceptance::FundingLimit::Total(max_funding);
    options
}

/// A valid, root-signed enrollment of the same node that the provider does not present.
fn other_provider(options: &PaidWorkOptions) -> PaidWorkOptions {
    let other = enrollment(
        &ProducerSigningKey::from_secret_bytes([7; 32]).unwrap(),
        &ProducerSigningKey::from_secret_bytes([8; 32]).unwrap(),
        *options.provider.node.as_bytes(),
        [3; 32],
    );
    let address = hellas_sdk::client::ProviderAddress::of(&other).unwrap();
    assert_eq!(address.node, options.provider.node);
    assert_ne!(address.enrollment, options.provider.enrollment);
    PaidWorkOptions {
        provider: address,
        ..options.clone()
    }
}

/// A buyer addressing another enrollment of this node is refused before it
/// signs a request, approves funding or writes a channel journal.
async fn check_other_enrollment_refused(
    options: &PaidWorkOptions,
    endpoint: &iroh::Endpoint,
    owner: Arc<hellas_sdk::client_owner::ClientOwner>,
    approvals: &Approvals,
) {
    let elsewhere = other_provider(options);
    let refused = |error: String| {
        assert!(error.contains("genesis pin mismatch"), "{error}");
    };
    refused(
        hellas_sdk::paid_client::request_paid_quote(
            &elsewhere,
            endpoint,
            &client_settlement(),
            FRIEND.principal(),
            None,
        )
        .await
        .expect_err("quote from another enrollment")
        .to_string(),
    );
    refused(
        PaidWorkSession::open(
            elsewhere.clone(),
            endpoint.clone(),
            client_settlement(),
            owner.clone(),
            SessionOpenMode::Any,
            SessionFundingOptions::default(),
        )
        .await
        .err()
        .expect("channel with another enrollment")
        .to_string(),
    );
    assert!(
        approvals.0.lock().unwrap().is_empty(),
        "another enrollment never reaches funding"
    );
    assert!(
        hellas_channel::work_store::discover_setups(
            &elsewhere.journal_root(),
            elsewhere.config.network()
        )
        .await
        .unwrap()
        .setups
        .is_empty()
    );
}

/// A job naming a contract the provider's policy does not admit: the
/// provider's own contract under another driver.
fn other_contract_job() -> hellas_sdk::job::Job {
    let admitted = hellas_rpc::FetchContract::http().unwrap();
    let other = hellas_rpc::FetchContract::new(
        admitted.adaptor(),
        "https-request-roots-and-spki-no-redirect-9.9.9",
    )
    .unwrap();
    assert_ne!(other, admitted);
    hellas_sdk::job::Job::fetch(
        shared_http_target(),
        PRICE,
        other,
        "openai".into(),
        "responses".into(),
        BODY.to_vec(),
        Assurance::ProducerSigned,
    )
    .unwrap()
}

/// The buyer's named contract is checked against the quoted, retained and
/// recovered policy before any funding approval.
async fn check_other_contract_refused(
    options: &PaidWorkOptions,
    endpoint: &iroh::Endpoint,
    owner: Arc<hellas_sdk::client_owner::ClientOwner>,
    approvals: &Approvals,
) {
    let funded = approvals.0.lock().unwrap().len();
    let error = PaidWorkSession::open(
        options.clone(),
        endpoint.clone(),
        client_settlement(),
        owner,
        SessionOpenMode::Job(&other_contract_job()),
        SessionFundingOptions::default(),
    )
    .await
    .err()
    .expect("a job under a contract the policy does not admit");
    assert!(
        matches!(error, hellas_sdk::paid_client::PaidClientError::Job(_)),
        "{error}"
    );
    assert_eq!(approvals.0.lock().unwrap().len(), funded);
}

/// The provider's one upstream, which its paid offer sells: the OpenAI
/// Responses path priced per request, or an HTTP upstream with its own
/// operations.
fn upstream(
    http: Option<&hellas_sdk::daemon_config::Backend>,
) -> hellas_sdk::daemon_config::Backend {
    use hellas_sdk::daemon_config::{BackendKind, Credential, Upstream};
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
                credentials: vec![Credential {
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
fn shared_resource(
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
fn paid_terms(http: Option<&hellas_sdk::daemon_config::Backend>) -> InvocationPolicy {
    let backend = upstream(http);
    shared_resource(&backend)
        .fetch_policy(&backend)
        .unwrap()
        .invocation_policy
}

fn shared_http_target() -> hellas_rpc::fetch::FetchTarget {
    hellas_rpc::fetch::FetchTarget::Resource {
        resource: shared_resource(&upstream(None)).resource,
        operation: 0,
    }
}

fn work_policy() -> InvocationPolicy {
    paid_terms(None)
}

fn work_config(devnet: &Devnet, journal_root: std::path::PathBuf) -> WorkConfig {
    WorkConfig::from_chain_dir(devnet.chain_dir(&journal_root, 0)).unwrap()
}

fn paid_policy() -> hellas_channel::model::paid_policy::PaidPolicy {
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

async fn start_provider(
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

async fn start_provider_for(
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
    let (routes, paused) = routes();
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
    let mut executor = hellas_executor::ExecutorSpawnConfig::new(signer.clone(), routes);
    executor.fetch_max_in_flight = 1;
    executor.fetch_queue_capacity = 1;
    let execution = hellas_executor::Executor::spawn_configured(
        executor,
        hellas_channel::test_support::context(),
    )
    .await
    .unwrap();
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
    let native = if let Some(http) = http {
        drop(execution);
        http.open_fetch(signer.clone(), hellas_channel::test_support::context())
            .await
            .unwrap()
    } else {
        hellas_sdk::Backend::fetch(execution, work_policy())
    };
    let backend = hellas_sdk::BackendEntry {
        backend: native,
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

fn addresses(provider: &hellas_sdk::daemon::testing::Daemon) -> Vec<std::net::SocketAddr> {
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
struct Approvals(std::sync::Mutex<Vec<Digest>>, tokio::sync::Notify);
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
        self.0.lock().unwrap().push(challenge);
        self.1.notify_one();
        hellas_authority::authenticator::Authenticator::assert(&FRIEND.passkey(), challenge).await
    }
}

/// The upstream: one programmed response, projected as one text delta and
/// a finished terminal.
#[derive(Clone)]
struct PausedFetch {
    inner: MockFetchProvider,
    pause: Arc<std::sync::atomic::AtomicBool>,
    fail: Arc<std::sync::atomic::AtomicBool>,
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}
impl hellas_executor::FetchProvider for PausedFetch {
    fn execution_environment(&self) -> ContentId {
        hellas_executor::FetchProvider::execution_environment(&self.inner)
    }
    fn run(&self, request: PreparedFetchRequest) -> hellas_executor::FetchProviderFuture<'_> {
        Box::pin(async move {
            if self.fail.swap(false, std::sync::atomic::Ordering::SeqCst) {
                return Err(hellas_executor::FetchProviderError::failed(
                    "upstream unavailable",
                ));
            }
            let response = hellas_executor::FetchProvider::run(&self.inner, request).await?;
            if self.pause.load(std::sync::atomic::Ordering::SeqCst) {
                self.started.notify_one();
                self.release.notified().await;
                eprintln!("h6: gated upstream released");
            }
            Ok(response)
        })
    }
}
impl PausedFetch {
    fn calls(&self, service: &str, method: &str, body: &[u8]) -> usize {
        self.inner.calls(service, method, body)
    }
}
fn routes() -> (FetchRouteRegistry, PausedFetch) {
    let environment = hellas_rpc::FetchContract::http().unwrap().manifest_id();
    let upstream = MockFetchProvider::new(environment);
    upstream.insert("openai", "responses", BODY, [b"upstream".to_vec()]);
    let upstream = PausedFetch {
        inner: upstream,
        pause: Arc::default(),
        fail: Arc::default(),
        started: Arc::default(),
        release: Arc::default(),
    };
    let mut routes = FetchRouteRegistry::new();
    routes
        .register(
            FetchRoute::new("openai", "responses"),
            FetchRouteEntry::new(Arc::new(upstream.clone()), Arc::new(Adaptor(environment)))
                .unwrap(),
        )
        .unwrap();
    (routes, upstream)
}

struct Adaptor(ContentId);
impl FetchAdaptorFactory for Adaptor {
    fn execution_environment(&self) -> ContentId {
        self.0
    }
    fn create(&self, call: &FetchCall) -> Result<FetchAdaptorSession, FetchAdaptorError> {
        Ok(FetchAdaptorSession {
            provider_request: PreparedFetchRequest::new(call, call.body.clone()),
            projector: Box::new(Projector(false)),
        })
    }
}

struct Projector(bool);
impl FetchProjector for Projector {
    fn project(&mut self, _: &[u8]) -> Result<Vec<ProjectedFetch>, FetchAdaptorError> {
        if std::mem::replace(&mut self.0, true) {
            return Ok(Vec::new());
        }
        let [head, body] = [
            HttpResponseEvent::Head {
                dropped_non_ascii: false,
                status: 200,
                headers: vec![],
            },
            HttpResponseEvent::Body {
                base64: "cGFpZC1vdXRwdXQ=".into(),
            },
        ]
        .map(|event| {
            hellas_rpc::fetch::encode_fetch_event_payload(&OutputEvent::Adaptor(
                AdaptorEvent::Http(event),
            ))
            .map_err(|_| FetchAdaptorError::failed("event encodes"))
        });
        let terminal =
            hellas_rpc::fetch::encode_http_terminal(hellas_rpc::output::HttpFraming::Length)
                .map_err(|_| FetchAdaptorError::failed("terminal encodes"))?;
        Ok(vec![
            ProjectedFetch::Event(head?),
            ProjectedFetch::Event(body?),
            ProjectedFetch::Terminal(terminal),
        ])
    }
    fn finish(&mut self) -> Result<Vec<ProjectedFetch>, FetchAdaptorError> {
        Ok(Vec::new())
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
/// a live proposer would. Unbounded: `run` guards the whole fixture against
/// a hang, and a per-phase deadline would drop a seal mid-commit.
async fn sealing_while<T>(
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

// The devnet heartbeat certifies idle heights. Opening only needs additional blocks
// when a funding or Open transaction is waiting for inclusion.
async fn include_submissions<T>(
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

async fn sealing_through_close<T>(
    devnet: &mut Devnet,
    _query: hellas_chain::WorkChannelQuery,
    work: impl std::future::Future<Output = T>,
) -> T {
    sealing_while(devnet, Duration::from_millis(100), work).await
}

fn signed_start(
    channel: &hellas_channel::model::work::PaidChannel,
    side: hellas_kernel::Side,
    height: u64,
    owed: Option<(hellas_kernel::LaneCert, hellas_kernel::Sig)>,
    signer: &Secp256k1Signer,
) -> hellas_kernel::Move {
    use hellas_kernel::*;
    let validity = Validity {
        from: height,
        through: height + MAX_START_VALIDITY_BLOCKS,
    };
    let cert = owed.map(|(cert, sig)| SignedLane {
        cert,
        auth: PartyAuth::signer(sig),
    });
    let digest = start_digest(
        channel.network(),
        channel.edge(),
        channel.payment_terms_hash(),
        side,
        0,
        cert.as_ref().map(|s| &s.cert),
        validity,
    );
    let authority = channel
        .payment_terms()
        .parties
        .get(side)
        .authority_of(signer.party_key())
        .unwrap();
    Move {
        edge: channel.edge(),
        terms: Terms::channel(*channel.payment_terms()),
        action: ChannelAction::Start {
            opener: side,
            own: 0,
            owed: cert,
            validity,
            auth: PartyAuth::new(authority, signer.sign(digest).into()),
        },
    }
}

async fn holdings(devnet: &Devnet, owner: SettlementKey) -> Vec<(CoinId, u64)> {
    devnet
        .coins(0, owner, [])
        .await
        .into_iter()
        .map(|(id, coin)| (id, coin.value))
        .collect()
}

// Drive real blocks until the provider's finalized state contains the expected
// coins. Each read follows publication; scheduler speed does not set a retry count.

async fn client_reshapes(devnet: &Devnet) -> Vec<hellas_kernel::Reshape> {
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

async fn check_client_funding(devnet: &Devnet, approvals: &Approvals, expected: usize) {
    let reshapes = Box::pin(client_reshapes(devnet)).await;
    assert_eq!(
        reshapes.len(),
        expected,
        "exactly one chain reshape per new channel"
    );
    let challenges = approvals.0.lock().unwrap();
    assert_eq!(challenges.len(), expected);
    for (reshape, challenge) in reshapes.iter().zip(challenges.iter()) {
        let out = reshape.outputs().as_slice()[0];
        assert_eq!(out.owner(), CLIENT_OWNER.key().into_kernel());
        assert_eq!(out.value(), CLIENT_FUNDING);
        let scope = out
            .delegation()
            .scope()
            .expect("the owner explicitly authorizes its own deposit limit");
        assert_eq!(out.delegate(), Some(client_settlement().party_key()));
        assert_eq!(
            scope,
            hellas_kernel::DepositScope {
                max_deposit: CLIENT_DEPOSIT,
                max_award: CLIENT_DEPOSIT,
                remainder: hellas_kernel::PayoutDestination::commitment(None),
                max_job_price: 0,
                expiry: scope.expiry,
            }
        );
        let change = reshape.outputs().as_slice()[1];
        assert_eq!(change.owner(), CLIENT_OWNER.key().into_kernel());
        assert_eq!(change.delegate(), None);
        assert!(change.value() > 0);
        assert_eq!(reshape.inputs().len(), 1, "fewest available inputs");
        assert_eq!(
            *challenge,
            Digest::from(
                *hellas_kernel::Reshape::payload_hash(
                    devnet.network(),
                    reshape.inputs(),
                    reshape.outputs()
                )
                .as_bytes()
            )
        );
    }
}

async fn advance_offline(devnet: &mut Devnet, relays: &remote::Relays) {
    let (tx, _) = delegate_allocation(
        devnet.allocations(),
        &OFFLINE_OWNER,
        client_settlement().party_key().into(),
    );
    relays.source.local.submit_tx(tx).await.unwrap();
    let block = devnet.seal().await;
    assert!(
        !block.txs().is_empty(),
        "offline interval includes a real state-changing block"
    );
    devnet.seal().await;
    devnet.seal().await;
}

async fn check_gateway_quote(
    options: &PaidWorkOptions,
    owner: Arc<hellas_sdk::client_owner::ClientOwner>,
) {
    use futures::StreamExt as _;
    use hellas_gateway::WorkExecutionBackend as _;
    let endpoint = bind_paid_endpoint(iroh::SecretKey::generate())
        .await
        .unwrap();
    let settlement = client_settlement();
    let quote = hellas_sdk::paid_client::request_paid_quote(
        options,
        &endpoint,
        &settlement,
        owner.principal(),
        None,
    )
    .await
    .unwrap();
    let gateway = hellas_sdk::ExecutorGateway::new(
        [(
            "test".into(),
            hellas_sdk::BackendEntry {
                backend: hellas_sdk::Backend::paid(
                    Some(quote.policy.invocation_policy),
                    options.clone(),
                    endpoint,
                    settlement,
                    owner,
                ),
                evaluator: None,
                max_in_flight: std::num::NonZeroUsize::new(32).unwrap(),
            },
        )]
        .into(),
        Arc::new(hellas_auth::ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap()),
        hellas_channel::test_support::context(),
    );
    let setups = async || {
        hellas_channel::work_store::discover_setups(
            &options.journal_root(),
            options.config.network(),
        )
        .await
        .unwrap()
        .setups
        .len()
    };
    let before = setups().await;

    assert!(
        matches!(
            gateway
                .fetch(
                    "test",
                    gateway
                        .jobs
                        .admit(&hellas_gateway::jobs::Request {
                            origin: hellas_gateway::jobs::Origin::Local,
                            method: "POST".into(),
                            path: "/v1/responses".into()
                        })
                        .unwrap(),
                    hellas_gateway::WorkFetchRequest {
                        service: "openai".into(),
                        method: "wrong-route".into(),
                        body: BODY.to_vec(),
                    }
                )
                .unwrap()
                .next()
                .await,
            Some(Err(hellas_gateway::WorkGatewayError::PreProposal(_)))
        ),
        "gateway checks the quoted route before requesting funding"
    );
    let oversized = format!(
        "{{\"input\":\"{}\"}}",
        "x".repeat(4096) // Over the quoted admission's request body limit.
    );
    assert!(
        matches!(
            gateway
                .fetch(
                    "test",
                    gateway
                        .jobs
                        .admit(&hellas_gateway::jobs::Request {
                            origin: hellas_gateway::jobs::Origin::Local,
                            method: "POST".into(),
                            path: "/v1/responses".into()
                        })
                        .unwrap(),
                    hellas_gateway::WorkFetchRequest {
                        service: "openai".into(),
                        method: "responses".into(),
                        body: oversized.into_bytes(),
                    }
                )
                .unwrap()
                .next()
                .await,
            Some(Err(hellas_gateway::WorkGatewayError::PreProposal(_)))
        ),
        "gateway admits the whole request before requesting funding"
    );
    gateway.drain().await.unwrap();
    assert_eq!(
        setups().await,
        before,
        "a refused request never funds a channel"
    );
}

/// The provider earns exactly the price on an automatically opened,
/// Fetch channel with an unsecured worker.
#[test]
fn a_paid_fetch_job_through_the_sdk_earns_the_price_without_a_deposit() {
    run(|runtime| paid_scenario(runtime, false));
}

#[test]
fn setup_reports_a_typed_error_if_remote_proofs_stay_unavailable() {
    run(|runtime| paid_scenario(runtime, true));
}

async fn payer_daemon_options(case: &PaidScenario<()>) -> hellas_sdk::daemon::Options {
    let now = UnixMillis(1);
    let store = hellas_authority::test_support::common_node::bootstrap_node(
        &case.client_home.join("authority"),
        case.options.config.network(),
        None,
        now,
    )
    .await
    .unwrap();
    let node = hellas_authority::node::NodeCoordinator::new(
        store,
        hellas_channel::test_support::context(),
    );
    hellas_sdk::daemon::Options {
        discovery: false,
        endpoint: None,
        remote_control: Default::default(),
        request_timeouts: Default::default(),
        context: hellas_channel::test_support::context(),
        prover: None,
        home: StoreLocation::for_test(&case.client_home),
        signer: Arc::new(ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap()),
        transport: case.client_transport.clone(),
        settlement: client_settlement(),
        owner: Some(case.approvals.clone()),
        chain: case.options.config.chain.clone(),
        node,
        content: case.options.content.clone(),
    }
}

/// A paid backend's `acceptance` section survives the config round trip
/// and refuses terms before any funding.
#[test]
fn daemon_refuses_a_quote_beyond_its_configured_payment_deadline() {
    use hellas_channel::model::acceptance::TermsRefusal;
    use hellas_sdk::daemon::Core;
    use hellas_sdk::daemon_config::Document;
    use hellas_sdk::paid_client::PaidClientError;

    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let options = payer_daemon_options(&case).await;
            // The daemon takes ownership of the fixture wallet.
            drop(case.owner);
            let document: Document = serde_json::from_value(serde_json::json!({
                "backends": {"buyer": {
                    "kind": "paid", "max_in_flight": 1, "max_price": PRICE,
                    "provider": case.options.provider.to_string(),
                    "addresses": case.options.provider_addrs,
                    "acceptance": {"max_payment_blocks": 1, "max_deposit": CLIENT_DEPOSIT}
                }}
            }))
            .unwrap();
            let restored: Document =
                serde_json::from_slice(&serde_json::to_vec(&document).unwrap()).unwrap();
            assert!(document == restored);

            let core = Core::open(options, restored).await.unwrap();
            let mut backend = core.execution().backend("buyer").unwrap().clone();
            let error = backend.quote(None).await.unwrap_err();
            assert!(
                matches!(
                    error,
                    PaidClientError::TermsRefused(TermsRefusal::PaymentSpan { maximum: 1, .. })
                ),
                "{error}"
            );
            core.shutdown().await.unwrap();
            case.endpoint.close().await;
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

struct PaidScenario<S = PaidWorkSession, Q = hellas_sdk::paid_client::PaidQuote> {
    identity: NodeIdentity,
    root: tempfile::TempDir,
    devnet: Devnet,
    /// The devnet's own executing node, which tests read the chain through;
    /// the provider itself reads by proof.
    provider_node: hellas_chain::node::FullNode,
    provider: hellas_sdk::daemon::testing::Daemon,
    provider_content: hellas_store::content::DiskStore,
    relays: remote::Relays,
    approvals: Arc<Approvals>,
    owner: Arc<hellas_sdk::client_owner::ClientOwner>,
    client_home: std::path::PathBuf,
    client_transport: iroh::SecretKey,
    endpoint: iroh::Endpoint,
    provider_config: WorkConfig,
    options: PaidWorkOptions,
    prepared_input: PreparedInvocation,
    quote: Q,
    session: S,
}

fn paid_scenario(
    runtime: commonware_runtime::tokio::Context,
    never_catches_up: bool,
) -> impl std::future::Future<Output = ()> {
    Box::pin(async move {
        if let Some(case) = Box::pin(paid_setup(runtime, never_catches_up)).await {
            Box::pin(paid_finish(case)).await;
        }
    })
}

async fn paid_fixture(runtime: commonware_runtime::tokio::Context) -> PaidScenario<()> {
    paid_fixture_for(runtime, None).await
}

async fn paid_fixture_for(
    runtime: commonware_runtime::tokio::Context,
    http: Option<hellas_sdk::daemon_config::Backend>,
) -> PaidScenario<()> {
    let check_gateway = http.is_none();
    paid_fixture_with(
        runtime,
        http,
        true,
        async move |options, endpoint, owner, approvals| {
            Box::pin(check_other_enrollment_refused(
                options,
                endpoint,
                owner.clone(),
                approvals,
            ))
            .await;
            Box::pin(check_other_contract_refused(
                options,
                endpoint,
                owner.clone(),
                approvals,
            ))
            .await;
            let quote = hellas_sdk::paid_client::request_paid_quote(
                options,
                endpoint,
                &client_settlement(),
                FRIEND.principal(),
                None,
            )
            .await
            .unwrap();
            assert_eq!(quote.funding_value, CLIENT_FUNDING);
            assert_eq!(quote.terms.side[0].cap, PRICE * 10);
            let journals = hellas_channel::work_store::discover_setups(
                &options.journal_root(),
                options.config.network(),
            )
            .await
            .unwrap();
            assert!(journals.setups.is_empty() && journals.unidentified.is_empty());
            if check_gateway {
                Box::pin(check_gateway_quote(options, owner.clone())).await;
            }
            assert!(
                approvals.0.lock().unwrap().is_empty(),
                "discovery never approves money"
            );
            quote
        },
    )
    .await
}

async fn paid_fixture_with<Q>(
    runtime: commonware_runtime::tokio::Context,
    http: Option<hellas_sdk::daemon_config::Backend>,
    heartbeat: bool,
    discover: impl AsyncFnOnce(
        &PaidWorkOptions,
        &iroh::Endpoint,
        Arc<hellas_sdk::client_owner::ClientOwner>,
        &Approvals,
    ) -> Q,
) -> PaidScenario<(), Q> {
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

    // Each owner delegates its allocation to its node's settlement key,
    // submitted through a validator URL by a client with no node.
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
    for tx in [provider_funding] {
        assert_eq!(
            submitter.submit_tx(tx).await.unwrap(),
            hellas_chain::SubmitTxOutcome::Enqueued
        );
    }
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
    let relays = remote::Relays::start(&devnet).await;
    let (provider, _, provider_content) =
        start_provider_for(root.path(), config.clone(), &identity, http.clone(), None).await;
    let authority = provider.administration().unwrap().node();
    let caller = hellas_authority::test_support::session(&authority, &secret).await;
    let command = || hellas_authority::model::grant::admin::WorkControlCommand::SetPaidPolicy {
        expected_revision: hellas_admission::Revision(0),
        policy: Box::new(policy.clone()),
    };
    provider
        .administration()
        .unwrap()
        .execute(&caller, auth::GrantId([0; 16]), command())
        .await
        .unwrap();
    assert_eq!(
        authority.paid_policy().await.unwrap().unwrap().policy,
        policy.clone()
    );
    assert!(matches!(
        provider
            .administration()
            .unwrap()
            .execute(&caller, auth::GrantId([0; 16]), command())
            .await,
        Err(
            hellas_authority::work_store::grant::NodeStoreError::Authority(
                auth::AuthorityError::Revision
            )
        )
    ));
    let daily = authority
        .authenticate_session(
            &secret,
            hellas_authority::node::SessionKey::Node(&ROOT.node_key()),
        )
        .await
        .unwrap();
    assert!(matches!(
        provider
            .administration()
            .unwrap()
            .execute(
                &daily,
                auth::GrantId([0; 16]),
                hellas_authority::model::grant::admin::WorkControlCommand::SetPaidPolicy {
                    expected_revision: hellas_admission::Revision(1),
                    policy: Box::new(policy.clone())
                }
            )
            .await,
        Err(
            hellas_authority::work_store::grant::NodeStoreError::Authority(
                auth::AuthorityError::StepUp
            )
        )
    ));
    drop(authority);
    let client_transport = iroh::SecretKey::generate();
    let provider_addrs = addresses(&provider);

    // The client: one job, paid, then settled.
    let client_producer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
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
    client_config.chain = client_config
        .chain
        .with_validators(relays.urls.clone())
        .unwrap();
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
    let owner = Arc::new(
        hellas_sdk::client_owner::ClientOwner::new(
            approvals.clone(),
            client_settlement().party_key(),
            &options.config.chain,
        )
        .unwrap(),
    );
    let endpoint = bind_paid_endpoint(client_transport.clone()).await.unwrap();
    assert!(!options.journal_root().exists());
    let quote = discover(&options, &endpoint, owner.clone(), &approvals).await;
    PaidScenario {
        identity,
        root,
        devnet,
        provider_node,
        provider,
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
        session: (),
    }
}

async fn paid_setup(
    runtime: commonware_runtime::tokio::Context,
    never_catches_up: bool,
) -> Option<PaidScenario> {
    let PaidScenario {
        identity,
        root,
        mut devnet,
        provider_node,
        provider,
        provider_content,
        mut relays,
        approvals,
        owner,
        client_home,
        client_transport,
        endpoint,
        provider_config,
        options,
        prepared_input,
        quote,
        session: (),
    } = paid_fixture(runtime).await;
    let mut options = options;
    let outage_budget = Duration::from_millis(250);
    if never_catches_up {
        options.timeout = Some(outage_budget);
        // Collateral needs a certified height before the buyer can request a quote.
        relays
            .source
            .tips_unavailable
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let error = Box::pin(hellas_sdk::paid_client::request_paid_quote(
            &options,
            &endpoint,
            &client_settlement(),
            owner.principal(),
            None,
        ))
        .await
        .expect_err("the deposit scope needs a certified tip");
        assert!(
            matches!(
                error,
                hellas_sdk::paid_client::PaidClientError::Timeout {
                    stage: "paid quote"
                }
            ),
            "the quote's deadline: {error}"
        );
        relays
            .source
            .tips_unavailable
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
    relays
        .source
        .unavailable
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let attempts = relays
        .source
        .attempts
        .load(std::sync::atomic::Ordering::SeqCst);
    if never_catches_up {
        // Start from the fixture's accepted quote. With certificates available
        // but holdings proofs unavailable, owner funding waits out the open's
        // one deadline.
        let job = tracked::job();
        let error = Box::pin(hellas_sdk::execution::open_paid_session(
            options,
            endpoint.clone(),
            client_settlement(),
            owner,
            SessionFundingOptions::default(),
            hellas_sdk::execution::PaidOpen::Job(&job, Some(&quote)),
            None,
        ))
        .await
        .err()
        .expect("owner funding cannot establish its inputs");
        assert!(
            matches!(
                error,
                hellas_sdk::execution::ExecutionError::Paid(
                    hellas_sdk::paid_client::PaidClientError::Timeout { stage: "paid open" }
                )
            ),
            "the open's deadline: {error}"
        );
        assert!(
            approvals.0.lock().unwrap().is_empty(),
            "unverified money cannot reach the passkey"
        );
        endpoint.close().await;
        provider.shutdown().await.unwrap();
        provider_content.close().await;
        relays.shutdown().await;
        devnet.shutdown().await;
        return None;
    }
    let open = PaidWorkSession::open(
        options.clone(),
        endpoint.clone(),
        client_settlement(),
        owner.clone(),
        SessionOpenMode::Any,
        SessionFundingOptions::default(),
    );
    tokio::pin!(open);
    // An unavailable source is read again at each new block, so the chain
    // keeps finalizing meanwhile, as a live one does.
    let retried = async {
        while relays
            .source
            .attempts
            .load(std::sync::atomic::Ordering::SeqCst)
            < attempts + 2
        {
            tokio::task::yield_now().await;
        }
    };
    tokio::select! {
        result = &mut open => panic!("setup ended before its proof read: {}", result.err().map_or_else(|| "unexpected success".into(), |error| error.to_string())),
        () = sealing_while(&mut devnet, Duration::from_millis(100), retried) => {},
    }
    assert!(
        approvals.0.lock().unwrap().is_empty(),
        "unverified money cannot reach the passkey"
    );
    relays
        .source
        .unavailable
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let session = sealing_while(&mut devnet, Duration::from_millis(100), &mut open)
        .await
        .unwrap();
    assert_eq!(
        approvals.0.lock().unwrap().len(),
        1,
        "one exact owner act opens the channel"
    );
    Box::pin(check_client_funding(&devnet, &approvals, 1)).await;
    assert!(!client_home.join("chain").exists());
    assert!(!root.path().join("client-authority").exists());
    Some(PaidScenario {
        identity,
        root,
        devnet,
        provider_node,
        provider,
        provider_content,
        relays,
        approvals,
        owner,
        client_home,
        client_transport,
        endpoint,
        provider_config,
        options,
        prepared_input,
        quote,
        session,
    })
}

async fn paid_finish(case: PaidScenario) {
    eprintln!("H4 setup complete; checking transport recovery");
    let PaidScenario {
        identity,
        root,
        mut devnet,
        provider_node: _,
        provider,
        provider_content,
        mut relays,
        approvals,
        owner,
        client_home,
        client_transport,
        endpoint,
        provider_config,
        options,
        prepared_input,
        quote,
        mut session,
    } = case;
    let setup_id = session.setup_id();
    assert_eq!(
        session.descriptor().channel().payment_terms().side[1].deposit,
        0
    );
    let principal = holdings(&devnet, PROVIDER_OWNER.key()).await;
    assert_eq!(principal.len(), 1);
    assert_eq!(principal[0].1, PROVIDER_PRINCIPAL);
    assert_eq!(
        session.descriptor().invocation_policy(),
        &quote.policy.invocation_policy
    );
    assert_eq!(
        session.descriptor().channel().payment_terms().side[0].deposit,
        CLIENT_DEPOSIT
    );
    let before = session.with_state(|state| state.cursor().0).await.unwrap();
    let connections = relays
        .source
        .connections
        .load(std::sync::atomic::Ordering::SeqCst);
    relays.disconnect();
    devnet.seal().await;
    devnet.seal().await;
    let resumed_height = devnet.height();
    // A dropped remote transport reconnects and catches up.
    while session.with_state(|state| state.cursor().0).await.unwrap() < resumed_height {
        hellas_channel::test_support::context()
            .sleep(hellas_channel::work::OBSERVATION_SETUP_POLL)
            .await;
    }
    assert!(resumed_height > before);
    assert!(
        relays
            .source
            .connections
            .load(std::sync::atomic::Ordering::SeqCst)
            > connections
    );
    // This client resumes its open channel from its own journal. A later
    // quote offers a new channel, as it would to a client that lost it.
    let later_quote = hellas_sdk::paid_client::request_paid_quote(
        &options,
        &endpoint,
        &client_settlement(),
        owner.principal(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(later_quote.retained_setup(), None);
    assert_ne!(
        &later_quote.terms,
        session.descriptor().channel().payment_terms()
    );
    session.shutdown().await;
    drop(session);
    endpoint.close().await;

    provider.shutdown().await.unwrap();
    provider_content.close().await;
    let (provider, upstream, provider_content) =
        start_provider(root.path(), provider_config, &identity).await;
    assert_eq!(
        provider
            .administration()
            .unwrap()
            .node()
            .paid_policy()
            .await
            .unwrap()
            .unwrap()
            .policy,
        paid_policy()
    );
    let mut options = options;
    options.provider_addrs = addresses(&provider);
    let endpoint = bind_paid_endpoint(client_transport.clone()).await.unwrap();
    eprintln!("H4 transport recovered; testing offline/stale-root recovery");
    let old_cursor = resumed_height;
    Box::pin(advance_offline(&mut devnet, &relays)).await;
    let offline_tip = devnet.height();
    assert!(offline_tip - old_cursor >= 3);
    // Only the reopening client uses these listeners; the live provider keeps
    // polling its original source without contaminating the proof-read count.
    let mut stale_relays = remote::Relays::start_at(&devnet, 2, Duration::ZERO).await;
    // Selection refuses a source below the retained floor before requesting
    // object proofs. With every relay stale, the open ends at its one
    // deadline rather than waiting for a proof read that cannot occur; the
    // refusal's reason is `stale_source_selection`'s to prove.
    let source_timeout = Duration::from_secs(1);
    let mut stale_options = options.clone();
    stale_options.config.chain = stale_options
        .config
        .chain
        .with_validators(stale_relays.urls.clone())
        .unwrap();
    stale_options.timeout = Some(source_timeout);
    let error = PaidWorkSession::open(
        stale_options,
        endpoint.clone(),
        client_settlement(),
        owner.clone(),
        SessionOpenMode::Any,
        SessionFundingOptions::default(),
    )
    .await
    .err()
    .expect("a source below the journal floor cannot reopen the channel");
    assert!(
        matches!(
            &error,
            hellas_sdk::paid_client::PaidClientError::Timeout { stage: "paid open" }
        ),
        "expected the open's deadline: {error}",
    );
    assert_eq!(
        stale_relays
            .source
            .attempts
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a stale source is rejected before reading object proofs",
    );
    assert_eq!(approvals.0.lock().unwrap().len(), 1);
    stale_relays.shutdown().await;
    let mut recovered = PaidWorkSession::open(
        options.clone(),
        endpoint.clone(),
        client_settlement(),
        owner.clone(),
        SessionOpenMode::Retained,
        SessionFundingOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(recovered.setup_id(), setup_id);
    assert_eq!(
        recovered.descriptor().channel().payment_terms().side[1].deposit,
        0
    );
    assert_eq!(approvals.0.lock().unwrap().len(), 1);
    // The heartbeat keeps sealing while the session reopens, so the head
    // may have moved past `offline_tip`.
    assert!(
        recovered
            .with_state(|state| state.cursor().0)
            .await
            .unwrap()
            >= offline_tip,
        "offline catch-up visits every missing height"
    );
    recovered.shutdown().await;
    drop(recovered);
    // A different enrollment has a separate derived journal directory.
    let other = other_provider(&options);
    assert_ne!(other.journal_root(), options.journal_root());
    let error = PaidWorkSession::open(
        other,
        endpoint.clone(),
        client_settlement(),
        owner.clone(),
        SessionOpenMode::Retained,
        SessionFundingOptions::default(),
    )
    .await
    .err()
    .expect("no retained channel under another enrollment");
    assert!(
        matches!(
            error,
            hellas_sdk::paid_client::PaidClientError::NoRetainedChannel
        ),
        "{error}"
    );
    assert_eq!(approvals.0.lock().unwrap().len(), 1);
    Box::pin(check_other_contract_refused(
        &options,
        &endpoint,
        owner.clone(),
        &approvals,
    ))
    .await;
    endpoint.close().await;
    eprintln!("H4 offline recovery complete; running paid job");
    let client_producer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
    let job = hellas_sdk::job::Job::fetch(
        shared_http_target(),
        PRICE,
        hellas_rpc::FetchContract::http().unwrap(),
        "openai".into(),
        "responses".into(),
        BODY.to_vec(),
        Assurance::ProducerSigned,
    )
    .unwrap();
    let job_folder = root.path().join("job");
    job.save(&job_folder).await.unwrap();
    let endpoint = bind_paid_endpoint(client_transport).await.unwrap();
    let mut session = PaidWorkSession::open(
        options.clone(),
        endpoint.clone(),
        client_settlement(),
        owner.clone(),
        SessionOpenMode::Any,
        SessionFundingOptions::default(),
    )
    .await
    .unwrap();
    session
        .run(None, &empty_content(), true, None)
        .await
        .unwrap();
    assert!(
        !session.needs_recovery(),
        "initial recovery has completed before this request"
    );
    // A signed failure retires unpaid.
    upstream
        .fail
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let failed = hellas_sdk::transact::transact(
        &mut session,
        &job,
        &client_producer,
        hellas_sdk::transact::TransactionOptions::default(),
    )
    .await
    .err()
    .expect("signed failure is reported without payment");
    let hellas_sdk::transact::TransactError::Client(
        hellas_sdk::paid_client::PaidClientError::InvocationFailed { work_id, .. },
    ) = failed
    else {
        panic!("unexpected failure: {failed}");
    };
    session
        .with_state(|state| {
            assert_eq!(
                state.ledger(hellas_kernel::Side::A).credited_cumulative(),
                0
            );
            assert!(state.last_payment(hellas_kernel::Side::A).is_none());
            assert!(matches!(
                state.terminal_by_id(work_id).unwrap().outcome,
                hellas_channel::work_store::TerminalOutcome::Rejected { .. }
            ));
        })
        .await
        .unwrap();
    assert!(!session.needs_recovery());
    session.shutdown().await;
    drop(session);
    let mut session = PaidWorkSession::open(
        options.clone(),
        endpoint.clone(),
        client_settlement(),
        owner.clone(),
        SessionOpenMode::Any,
        SessionFundingOptions::default(),
    )
    .await
    .unwrap();
    session
        .run(None, &empty_content(), true, None)
        .await
        .unwrap();
    upstream
        .pause
        .store(true, std::sync::atomic::Ordering::SeqCst);
    {
        let first = hellas_sdk::transact::transact(
            &mut session,
            &job,
            &client_producer,
            hellas_sdk::transact::TransactionOptions::default(),
        );
        tokio::pin!(first);
        tokio::select! {
            result = &mut first => panic!("job completed before interruption: {:?}", result.err()),
            () = upstream.started.notified() => {},
        }
        // The provider has accepted and dispatched, but has exposed no output.
    }
    assert!(
        session.needs_recovery(),
        "cancellation keeps recovery armed for the next request"
    );
    eprintln!("h6: first attempt interrupted after backend dispatch");
    let interrupted = session
        .with_state(|state| {
            let jobs = state.jobs().collect::<Vec<_>>();
            assert_eq!(jobs.len(), 1);
            eprintln!("h6: interrupted client phase {:?}", jobs[0].phase());
            (jobs[0].work_id(), jobs[0].authorization().proposal_nonce)
        })
        .await
        .unwrap();
    session.shutdown().await;
    drop(session);
    upstream
        .pause
        .store(false, std::sync::atomic::Ordering::SeqCst);
    upstream.release.notify_one();
    let mut session = PaidWorkSession::open(
        options.clone(),
        endpoint.clone(),
        client_settlement(),
        owner.clone(),
        SessionOpenMode::Any,
        SessionFundingOptions::default(),
    )
    .await
    .unwrap();
    session
        .with_state(|state| {
            assert!(
                state.jobs().all(|job| job.prepared_input().is_empty()),
                "reopened Fetch journals retain metadata only"
            );
        })
        .await
        .unwrap();
    let loaded = hellas_sdk::job::Job::load(&job_folder).await.unwrap();
    let result = hellas_sdk::transact::transact(
        &mut session,
        &loaded,
        &client_producer,
        hellas_sdk::transact::TransactionOptions::default(),
    )
    .await
    .unwrap();
    eprintln!("h6: accepted retry paid once");
    assert!(
        !session.needs_recovery(),
        "the completed payment clears recovery"
    );
    assert_eq!(
        result.work_id, interrupted.0,
        "the original accepted work resumes"
    );
    assert_eq!(
        session
            .with_state(|state| state.proposal_nonce_high_water(hellas_kernel::Side::A))
            .await
            .unwrap(),
        interrupted.1,
        "retry creates no second proposal"
    );
    eprintln!("H4 paid job complete; settling");
    session.shutdown().await;
    drop(session);
    let settled_provider_payout = sealing_while(
        &mut devnet,
        Duration::from_millis(100),
        hellas_sdk::paid_client::settle_channel(
            &options,
            setup_id,
            owner.principal(),
            &client_settlement(),
        ),
    )
    .await
    .unwrap()
    .provider_payout;

    assert_eq!(result.setup_id, setup_id);
    assert_eq!(result.job_price, PRICE);
    assert_eq!(result.credited_cumulative, PRICE, "one job at its price");
    assert_eq!(
        settled_provider_payout, PRICE,
        "the settled close paid the provider the price",
    );
    assert_eq!(upstream.calls("openai", "responses", BODY), 1);

    assert_eq!(
        approvals.0.lock().unwrap().len(),
        1,
        "a reopened channel never prompts again"
    );

    // The automatic open leaves the provider principal in its original coin.
    let earnings = holdings(&devnet, PROVIDER_OWNER.key()).await;
    assert_eq!(
        earnings
            .iter()
            .filter(|(_, value)| *value == PRICE)
            .map(|(_, value)| *value)
            .collect::<Vec<_>>(),
        vec![PRICE],
        "EARNINGS: exactly the job price",
    );
    assert_eq!(
        holdings(&devnet, CLIENT_OWNER.key())
            .await
            .iter()
            .map(|(_, value)| *value)
            .collect::<Vec<_>>(),
        vec![CLIENT_FUNDING - PRICE, 2 * CLIENT_FUNDING],
        "the client got back its funding less exactly the price",
    );

    assert_eq!(earnings.len(), 2);
    assert!(earnings.contains(&principal[0]));
    eprintln!("H4 settlement complete; opening second channel");
    // A kept quote is used only if it can still fund a channel. A session
    // opened with one that cannot asks for a fresh quote instead, which a
    // zero funding limit refuses and the real limits fund.
    let refused = hellas_sdk::execution::open_paid_session(
        capped(&options, 0),
        endpoint.clone(),
        client_settlement(),
        owner.clone(),
        SessionFundingOptions::default(),
        hellas_sdk::execution::PaidOpen::Job(&job, Some(&later_quote)),
        None,
    )
    .await
    .err()
    .expect("the fresh quote exceeds a zero funding limit");
    assert!(
        matches!(
            refused,
            hellas_sdk::execution::ExecutionError::Paid(
                hellas_sdk::paid_client::PaidClientError::TermsRefused(
                    hellas_channel::model::acceptance::TermsRefusal::Funding { .. }
                )
            )
        ),
        "{refused}"
    );
    devnet.seal_through(quote.terms.horizon.get()).await;
    let mut second = sealing_while(
        &mut devnet,
        Duration::from_millis(100),
        hellas_sdk::execution::open_paid_session(
            options.clone(),
            endpoint.clone(),
            client_settlement(),
            owner.clone(),
            SessionFundingOptions::default(),
            hellas_sdk::execution::PaidOpen::Job(&job, Some(&quote)),
            None,
        ),
    )
    .await
    .unwrap();
    Box::pin(check_client_funding(&devnet, &approvals, 2)).await;
    let second_setup_id = second.setup_id();
    assert_ne!(second_setup_id, setup_id);
    assert_eq!(
        second.descriptor().channel().payment_terms().side[1].deposit,
        0
    );
    second.shutdown().await;
    drop(second);
    let retained = hellas_sdk::paid_client::retained_settlement_channels(
        &options.journal_root(),
        options.config.network(),
        options.provider,
        owner.principal(),
        owner.delegate(),
    )
    .await
    .unwrap();
    assert_eq!(retained.len(), 2);
    assert!(retained.iter().any(|item| item.setup_id == setup_id));
    assert!(retained.iter().any(|item| item.setup_id == second_setup_id));
    let second = PaidWorkSession::open(
        options.clone(),
        endpoint.clone(),
        client_settlement(),
        owner.clone(),
        SessionOpenMode::Any,
        SessionFundingOptions::default(),
    )
    .await
    .unwrap();
    Box::pin(provider_close_offline(&mut devnet, second, prepared_input)).await;
    assert_eq!(
        approvals.0.lock().unwrap().len(),
        2,
        "the offline close releases no new client signature"
    );
    endpoint.close().await;
    assert!(!client_home.join("chain").exists());
    provider.shutdown().await.unwrap();
    provider_content.close().await;
    relays.shutdown().await;
    devnet.shutdown().await;
}

async fn provider_close_offline(
    devnet: &mut Devnet,
    mut session: PaidWorkSession,
    input: PreparedInvocation,
) {
    use hellas_chain::{WorkBlocks, work_view::WorkChannelQuery};
    let result = session
        .run(Some(input), &empty_content(), false, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.credited_cumulative, PRICE);
    let certificate = session
        .with_state(|state| state.banked_certificate(hellas_kernel::Side::A))
        .await
        .unwrap()
        .unwrap();
    let channel = session.descriptor().channel().clone();
    session.shutdown().await;
    drop(session);
    let provider_before = holdings(devnet, PROVIDER_OWNER.key()).await;
    let start = signed_start(
        &channel,
        hellas_kernel::Side::B,
        devnet.height(),
        Some(certificate),
        &provider_settlement(),
    );
    let local = devnet.validator_light_client(0);
    local
        .submit_tx(hellas_chain::domain::Transaction::Kernel(
            hellas_kernel::Tx::move_action(start),
        ))
        .await
        .unwrap();
    devnet.seal().await;
    let source = WorkBlocks::new(local);
    let query = WorkChannelQuery {
        edge: channel.edge(),
        funding: Default::default(),
    };
    let snapshot = source
        .work_channel_snapshot(query.clone())
        .await
        .unwrap()
        .unwrap();
    let Some(pending) = snapshot.record() else {
        panic!("provider start opens an actual contest")
    };
    assert_eq!(
        pending.lanes[0], PRICE,
        "A can settle only B's certified cumulative while B is absent"
    );
    while devnet.height() < pending.start_height + channel.payment_terms().timing.response {
        devnet.seal().await;
    }
    let node = devnet.full_node(0).clone();
    sealing_while(devnet, Duration::from_millis(100), async {
        let mut finalized = node.finalized();
        loop {
            finalized.borrow_and_update();
            if source
                .work_channel_snapshot(query.clone())
                .await
                .unwrap()
                .unwrap()
                .edge()
                .is_none()
            {
                break;
            }
            finalized.changed().await.expect("provider remains running");
        }
    })
    .await;
    assert!(
        source
            .work_channel_snapshot(query)
            .await
            .unwrap()
            .unwrap()
            .edge()
            .is_none()
    );
    assert_eq!(
        holdings(devnet, CLIENT_OWNER.key())
            .await
            .iter()
            .map(|(_, value)| value)
            .sum::<u64>(),
        CLIENT_OWNER.balance - 2 * PRICE
    );
    let provider_after = holdings(devnet, PROVIDER_OWNER.key()).await;
    // Both owners have a nonzero return; B receives the second channel output.
    let earnings =
        hellas_kernel::Payout::new(PROVIDER_OWNER.key().into_kernel(), PRICE).id(channel.edge(), 1);
    assert_eq!(
        provider_after
            .iter()
            .find(|(id, _)| *id == earnings)
            .map(|(_, value)| *value),
        Some(PRICE),
        "this payment close pays the exact price"
    );
    for coin in provider_before {
        assert!(
            provider_after.contains(&coin),
            "unspent coins survive settlement"
        );
    }
}

/// B, with no node, buys one run of a program A has never seen through an
/// automatic offer, and pays for it exactly once.
#[cfg(target_os = "linux")]
#[test]
fn unseen_program_pays_exactly_once() {
    run(automatic::exercise);
}

#[test]
fn remote_object_reads_verify_current_state_and_reject_forged_witnesses() {
    run(remote::proofs);
}

#[test]
fn a_responsive_source_below_the_journal_height_is_not_selected() {
    run(remote::stale_source_selection);
}

#[test]
fn paid_startup_selects_a_source_at_the_retained_journal_floor() {
    run(remote::paid_startup_uses_the_retained_floor);
}

#[test]
fn cancelled_initial_observation_releases_its_journal_before_a_retry() {
    run(|runtime| {
        Box::pin(remote::opening_cancellation_releases_the_mounted_client_journal(runtime))
    });
}
