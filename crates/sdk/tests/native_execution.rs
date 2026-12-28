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

use hellas_auth::assert_err;
use hellas_auth::authority::{self as auth, UnixMillis};
use hellas_auth::test_support::actors::{FRIEND, ROOT};
use hellas_auth::{Digest, ProducerSigningKey};
use hellas_chain::client::RemoteLightClient;
use hellas_chain::domain::SettlementKey;
use hellas_chain::test_support::devnet::{
    Devnet, DevnetConfig, GenesisOwner, OwnerKind, delegate_allocation, run,
};
use hellas_chain::{FinalizedWorkView as _, LightClient as _};
use hellas_channel::test_support::{HANG_GUARD, enrollment};
use hellas_kernel::{CoinId, Secp256k1Signer};
use hellas_rpc::output::OutputEvent;
use hellas_rpc::protocol::invocation::{self as invocation, InvocationPolicy, PreparedInvocation};
use hellas_rpc::{Assurance, ContentId};
use hellas_sdk::paid_client::{
    PaidClientError, PaidQuote, PaidWorkOptions, PaidWorkSession, SessionFundingOptions,
    SessionOpenMode,
};
use hellas_sdk::work_config::WorkConfig;
use hellas_sdk::{
    NodeIdentity,
    client_owner::ClientOwner,
    engine::{self, ExecutionError},
    job::{Job, JobInput},
};
use hellas_store::content::{LocalStore, Scope};

#[path = "support/paid.rs"]
pub mod fixture;
use fixture::*;

async fn source_content(objects: impl IntoIterator<Item = Vec<u8>>) -> (LocalStore, Scope) {
    let (store, scope) = empty_content();
    for bytes in objects {
        hellas_channel::content::upload_object(&store, &bytes)
            .await
            .unwrap();
    }
    (store, scope)
}

/// Prevent synthetic block production from exhausting a live job's admission window.
const PAID_JOB_SEAL_PERIOD: Duration = Duration::from_secs(1);

type OpenedSession<E = PaidClientError> = Result<PaidWorkSession, E>;

/// Open with default funding controls. Nothing runs before the first poll, and
/// `owner` moves in so each caller decides how long the wallet lock lives.
fn open_session_as<'a>(
    options: &PaidWorkOptions,
    endpoint: &iroh::Endpoint,
    key: &Secp256k1Signer,
    owner: Arc<ClientOwner>,
    mode: SessionOpenMode<'a>,
) -> impl Future<Output = OpenedSession> + use<'a> {
    PaidWorkSession::open(
        options.clone(),
        endpoint.clone(),
        key.clone(),
        owner,
        mode,
        SessionFundingOptions::default(),
    )
}

fn open_session<'a>(
    options: &PaidWorkOptions,
    endpoint: &iroh::Endpoint,
    owner: Arc<ClientOwner>,
    mode: SessionOpenMode<'a>,
) -> impl Future<Output = OpenedSession> + use<'a> {
    open_session_as(options, endpoint, &client_settlement(), owner, mode)
}

/// The opening does not borrow `case`, so its devnet can seal meanwhile.
fn open_case<'a>(
    case: &PaidScenario,
    mode: SessionOpenMode<'a>,
) -> impl Future<Output = OpenedSession> + use<'a> {
    open_session(&case.options, &case.endpoint, case.owner.clone(), mode)
}

/// The one lifecycle without a delivery callback: the test reports.
#[expect(
    clippy::result_large_err,
    reason = "tests match the SDK's own error type"
)]
async fn execute(
    session: engine::Session<'_>,
    input: JobInput,
    terms: engine::ExecutionTerms,
    signer: &ProducerSigningKey,
    observers: engine::ExecutionObservers,
    attempt: Option<&mut engine::ExecutionAttempt>,
) -> Result<engine::Completed, ExecutionError> {
    let request = hellas_sdk::WorkRequest::Job(input, Default::default());
    let run = session.execute(&request, terms, signer, observers, attempt);
    Ok(Box::pin(run).await?)
}

impl PaidScenario {
    fn open_job<'a>(
        &self,
        job: &'a Job,
        cap: u64,
        approval: Arc<dyn hellas_sdk::paid_client::FundingApproval>,
    ) -> impl Future<Output = OpenedSession> + use<'a> {
        PaidWorkSession::open(
            capped(&self.options, cap),
            self.endpoint.clone(),
            client_settlement(),
            self.owner.clone(),
            SessionOpenMode::Job(job),
            SessionFundingOptions {
                approval: Some(approval),
                on_quote: None,
            },
        )
    }

    #[expect(
        clippy::result_large_err,
        reason = "tests match the SDK's own error type"
    )]
    fn tracked<'a>(
        &self,
        attempt: &'a mut engine::ExecutionAttempt,
        job: &'a Job,
        options: PaidWorkOptions,
        approval: Option<Arc<dyn hellas_sdk::paid_client::FundingApproval>>,
    ) -> impl Future<Output = OpenedSession<ExecutionError>> + use<'a> {
        assert_eq!(options.expected_price, job.price());
        engine::open_paid(
            options,
            self.endpoint.clone(),
            client_settlement(),
            self.owner.clone(),
            SessionFundingOptions {
                approval,
                on_quote: None,
            },
            job,
            None,
            Some(attempt),
        )
    }

    async fn buyer_book(
        &self,
        setup_id: hellas_channel::model::bundle::SetupId,
    ) -> (
        hellas_channel::model::setup::WorkChannelDescriptor,
        hellas_channel::work_store::ChannelStore,
    ) {
        use hellas_channel::work_store::{ChannelStore, SetupStore};
        let verifier = hellas_kernel::Secp256k1Verifier::new();
        let root = self.options.journal_root();
        let side = hellas_kernel::Side::A;
        let setup = SetupStore::open_existing(
            &root,
            self.options.config.network(),
            setup_id,
            side,
            &verifier,
        )
        .await
        .unwrap();
        let descriptor = setup.state().close_descriptor().unwrap().clone();
        let origin = setup.state().origin().unwrap();
        drop(setup);
        let channel = ChannelStore::open_existing(
            &root,
            descriptor.channel().clone(),
            side,
            origin,
            self.options.content.clone(),
            &verifier,
        )
        .await
        .unwrap();
        (descriptor, channel)
    }
}

fn alternate_chain(chain: &hellas_chain::chain_dir::ChainDir) -> hellas_chain::chain_dir::ChainDir {
    use commonware_cryptography::{Hasher as _, Sha256};
    use hellas_chain::genesis::{ChainProfile, CustomChainFile};
    let mut genesis = chain.genesis().clone();
    genesis.allocations[0].balance += 1;
    let genesis_json = serde_json::to_string(&genesis).unwrap();
    let mut trust = chain.trust().clone();
    trust.genesis_sha256 = hex::encode(Sha256::hash(&[genesis_json.as_bytes()]));
    let profile = ChainProfile::custom(CustomChainFile {
        genesis_json,
        trust,
        validators: chain.validators().to_vec(),
    })
    .unwrap();
    let other = hellas_chain::chain_dir::ChainDir::open(chain.home(), &profile).unwrap();
    assert_eq!(other.network_id(), chain.network_id());
    assert_ne!(other.state_key(), chain.state_key());
    other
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
    owner: Arc<ClientOwner>,
    approvals: &Approvals,
) {
    let elsewhere = other_provider(options);
    assert_err!(quote_for(&elsewhere, endpoint, FRIEND.principal()).await,
        error if error.to_string().contains("genesis pin mismatch"));
    assert_err!(open_session(&elsewhere, endpoint, owner, SessionOpenMode::Any).await,
        error if error.to_string().contains("genesis pin mismatch"));
    assert!(
        approvals.0.lock().unwrap().is_empty(),
        "another enrollment never reaches funding"
    );
    assert_eq!(setup_count(&elsewhere).await, 0);
}

async fn setup_count(options: &PaidWorkOptions) -> usize {
    let inventory = hellas_channel::work_store::discover_setups(
        &options.journal_root(),
        options.config.network(),
    )
    .await
    .unwrap();
    assert!(inventory.unidentified.is_empty());
    inventory.setups.len()
}

/// A job naming a contract the provider's policy does not admit: the
/// provider's own contract under another driver.
fn other_contract_job() -> Job {
    let admitted = hellas_rpc::FetchContract::http().unwrap();
    let other = hellas_rpc::FetchContract::new(
        admitted.adaptor(),
        "https-request-roots-and-spki-no-redirect-9.9.9",
    )
    .unwrap();
    assert_ne!(other, admitted);
    Job::fetch(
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
    owner: Arc<ClientOwner>,
    approvals: &Approvals,
) {
    let funded = approvals.0.lock().unwrap().len();
    let job = other_contract_job();
    assert_err!(
        open_session(options, endpoint, owner, SessionOpenMode::Job(&job)).await,
        PaidClientError::Job(_)
    );
    assert_eq!(approvals.0.lock().unwrap().len(), funded);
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

async fn check_gateway_quote(options: &PaidWorkOptions) {
    use futures::StreamExt as _;
    // A denied signature can leave an unsigned reservation. Keep it out of the scenario wallet.
    let home = tempfile::tempdir().unwrap();
    let mut isolated = options.clone();
    isolated.config.chain = hellas_chain::chain_dir::ChainDir::open(
        &StoreLocation::for_test(home.path()),
        &options.config.chain,
    )
    .unwrap();
    let options = &isolated;
    let approvals = Arc::new(Approvals::default());
    let owner = buyer_owner(approvals.clone(), &options.config.chain);
    let endpoint = bind_paid_endpoint(iroh::SecretKey::generate())
        .await
        .unwrap();
    let quote = quote_for(options, &endpoint, owner.principal())
        .await
        .unwrap();
    let gateway = buyer_gateway(quote.policy.invocation_policy, options, endpoint, owner, 32);
    let before = setup_count(options).await;
    let oversized = format!("{{\"input\":\"{}\"}}", "x".repeat(4096));
    for (route, body) in [("wrong-route", BODY), ("responses", oversized.as_bytes())] {
        assert_err!(
            buyer_fetch(&gateway, route, body).next().await.unwrap(),
            hellas_gateway::WorkGatewayError::PreProposal(_)
        );
    }
    approvals.2.store(true, std::sync::atomic::Ordering::SeqCst);
    let failed = buyer_fetch(&gateway, "responses", BODY)
        .next()
        .await
        .unwrap()
        .unwrap_err();
    approvals
        .2
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(
        matches!(failed, hellas_gateway::WorkGatewayError::Execution(_)),
        "a failure at the funding signature must not fall back: {failed:?}"
    );
    gateway.drain().await.unwrap();
    assert!(approvals.0.lock().unwrap().is_empty());
    assert_eq!(
        setup_count(options).await,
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

async fn payer_daemon_options(case: &PaidScenario) -> hellas_sdk::daemon::Options {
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
        signer: Arc::new(client_producer()),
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
            let mut target = core.execution().target("buyer").unwrap().clone();
            let hellas_sdk::node::Error::Execution(error) = target.quote(None).await.unwrap_err()
            else {
                panic!("the quote reports its refusal")
            };
            assert!(
                matches!(
                    *error,
                    ExecutionError::Paid(PaidClientError::TermsRefused(
                        TermsRefusal::PaymentSpan { maximum: 1, .. }
                    ))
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

type PaidScenario<Q = PaidQuote> = fixture::PaidScenario<Q, remote::Relays>;

impl<Q> PaidScenario<Q> {
    async fn shutdown(mut self) {
        self.endpoint.close().await;
        self.provider.shutdown().await.unwrap();
        self.provider_content.close().await;
        self.relays.shutdown().await;
        self.devnet.shutdown().await;
    }
}

fn paid_scenario(
    runtime: commonware_runtime::tokio::Context,
    never_catches_up: bool,
) -> impl std::future::Future<Output = ()> {
    Box::pin(async move {
        if let Some((case, session)) = Box::pin(paid_setup(runtime, never_catches_up)).await {
            Box::pin(paid_finish(case, session)).await;
        }
    })
}

// Return the scenario future directly to avoid stacking three large poll frames.
fn paid_fixture(runtime: commonware_runtime::tokio::Context) -> impl Future<Output = PaidScenario> {
    paid_fixture_for(runtime, None)
}

fn paid_fixture_for(
    runtime: commonware_runtime::tokio::Context,
    http: Option<hellas_sdk::daemon_config::Backend>,
) -> impl Future<Output = PaidScenario> {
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
            let quote = quote_for(options, endpoint, FRIEND.principal())
                .await
                .unwrap();
            assert_eq!(quote.funding_value, CLIENT_FUNDING);
            assert_eq!(quote.terms.side[0].cap, PRICE * 10);
            assert_eq!(setup_count(options).await, 0);
            if check_gateway {
                Box::pin(check_gateway_quote(options)).await;
            }
            assert!(
                approvals.0.lock().unwrap().is_empty(),
                "discovery never approves money"
            );
            quote
        },
    )
}

fn paid_fixture_with<Q>(
    runtime: commonware_runtime::tokio::Context,
    http: Option<hellas_sdk::daemon_config::Backend>,
    heartbeat: bool,
    discover: impl AsyncFnOnce(&PaidWorkOptions, &iroh::Endpoint, Arc<ClientOwner>, &Approvals) -> Q,
) -> impl Future<Output = PaidScenario<Q>> {
    scenario(
        runtime,
        http,
        heartbeat,
        async |devnet| {
            let relays = remote::Relays::start(devnet).await;
            let urls = relays.urls.clone();
            (relays, urls)
        },
        discover,
    )
}

#[expect(
    clippy::result_large_err,
    reason = "tests match the SDK's own error type"
)]
fn open_quoted<'a>(
    options: PaidWorkOptions,
    endpoint: &iroh::Endpoint,
    owner: &Arc<ClientOwner>,
    job: &'a Job,
    quote: &'a PaidQuote,
) -> impl Future<Output = OpenedSession<ExecutionError>> + use<'a> {
    engine::open_paid(
        options,
        endpoint.clone(),
        client_settlement(),
        owner.clone(),
        SessionFundingOptions::default(),
        job,
        Some(quote),
        None,
    )
}

async fn quote_for(
    options: &PaidWorkOptions,
    endpoint: &iroh::Endpoint,
    principal: auth::PrincipalId,
) -> Result<PaidQuote, PaidClientError> {
    Box::pin(hellas_sdk::paid_client::request_paid_quote(
        options,
        endpoint,
        &client_settlement(),
        principal,
        None,
    ))
    .await
}

async fn paid_setup(
    runtime: commonware_runtime::tokio::Context,
    never_catches_up: bool,
) -> Option<(PaidScenario, PaidWorkSession)> {
    use hellas_sdk::{engine::ExecutionError::Paid, paid_client::PaidClientError::Timeout};
    let mut case = paid_fixture(runtime).await;
    if never_catches_up {
        case.options.timeout = Some(Duration::from_millis(250));
        // A deposit quote requires a certified tip. Funding additionally needs coin proofs.
        case.relays.block_tips(true);
        let quote = quote_for(&case.options, &case.endpoint, case.owner.principal()).await;
        assert_err!(
            quote,
            Timeout {
                stage: "paid quote"
            }
        );
        case.relays.block_tips(false);
        case.relays.block_proofs(true);
        let job = tracked::job();
        let open = open_quoted(
            case.options.clone(),
            &case.endpoint,
            &case.owner,
            &job,
            &case.quote,
        );
        assert_err!(Box::pin(open).await, Paid(Timeout { stage: "paid open" }));
        assert!(case.approvals.0.lock().unwrap().is_empty());
        case.shutdown().await;
        return None;
    }

    case.relays.block_proofs(true);
    let attempts = case.relays.proof_attempts();
    let open = open_case(&case, SessionOpenMode::Any);
    tokio::pin!(open);
    // Follow real blocks through two failed reads before permitting owner approval.
    let retried = async {
        while case.relays.proof_attempts() < attempts + 2 {
            tokio::task::yield_now().await;
        }
    };
    let period = Duration::from_millis(100);
    tokio::select! {
        result = &mut open => panic!("setup ended before retry: {:?}", result.err()),
        () = sealing_while(&mut case.devnet,period,retried) => {},
    }
    assert!(case.approvals.0.lock().unwrap().is_empty());
    case.relays.block_proofs(false);
    let session = sealing_while(&mut case.devnet, period, &mut open)
        .await
        .unwrap();
    Box::pin(check_client_funding(&case.devnet, &case.approvals, 1)).await;
    assert!(!case.client_home.join("chain").exists());
    assert!(!case.root.path().join("client-authority").exists());
    Some((case, session))
}

async fn replay_paid_job(
    options: &PaidWorkOptions,
    endpoint: &iroh::Endpoint,
    owner: &Arc<ClientOwner>,
    upstream: &PausedFetch,
    job: &Job,
    job_folder: &std::path::Path,
) -> hellas_sdk::paid_client::PaidWorkResult {
    let client_producer = client_producer();
    let reopen = async || {
        open_session(options, endpoint, owner.clone(), SessionOpenMode::Any)
            .await
            .unwrap()
    };
    let mut session = reopen().await;
    session.recover_retained().await.unwrap();
    assert!(
        !session.needs_recovery(),
        "initial recovery has completed before this request"
    );
    // A signed failure retires unpaid.
    upstream
        .fail
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let failed = engine::buy(
        &mut session,
        job,
        &client_producer,
        Default::default(),
        None,
    )
    .await
    .err()
    .expect("signed failure is reported without payment");
    let ExecutionError::Paid(PaidClientError::InvocationFailed { work_id, .. }) = failed else {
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
    session.recover_retained().await.unwrap();
    assert!(!session.needs_recovery());
    session.shutdown().await;
    drop(session);
    let mut session = reopen().await;
    session.recover_retained().await.unwrap();
    upstream
        .pause
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let stored = engine::Stored::paid(
        &options.config.chain,
        options.provider,
        owner.principal(),
        job,
        [1; 16],
    );
    let mut attempt = stored.open().await.unwrap();
    attempt
        .bind_target(engine::ExecutionTarget {
            network: options.config.network(),
            provider: options.provider,
        })
        .await
        .unwrap();
    {
        let first = engine::buy(
            &mut session,
            job,
            &client_producer,
            Default::default(),
            Some(&mut attempt),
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
    let interrupted = session
        .with_state(|state| {
            let jobs = state.jobs().collect::<Vec<_>>();
            assert_eq!(jobs.len(), 1);
            (jobs[0].work_id(), jobs[0].authorization().proposal_nonce)
        })
        .await
        .unwrap();
    session.shutdown().await;
    drop(session);
    upstream.resume();
    let mut session = reopen().await;
    session
        .with_state(|state| {
            assert!(
                state.jobs().all(|job| job.prepared_input().is_empty()),
                "reopened Fetch journals retain metadata only"
            );
        })
        .await
        .unwrap();
    drop(attempt);
    let mut attempt = stored.reopen().await.unwrap();
    let loaded = Job::load(job_folder).await.unwrap();
    let result = engine::buy(
        &mut session,
        &loaded,
        &client_producer,
        Default::default(),
        Some(&mut attempt),
    )
    .await
    .unwrap();
    session.recover_retained().await.unwrap();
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
    session.shutdown().await;
    drop(session);
    result
}

async fn paid_finish(case: PaidScenario, mut session: PaidWorkSession) {
    let PaidScenario {
        identity,
        root,
        mut devnet,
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
        ..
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
    let connections = relays.accepted();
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
    assert!(relays.accepted() > connections);
    // This client resumes its open channel from its own journal. A later
    // quote offers a new channel, as it would to a client that lost it.
    let later_quote = quote_for(&options, &endpoint, owner.principal())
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
    assert_err!(
        open_session(
            &stale_options,
            &endpoint,
            owner.clone(),
            SessionOpenMode::Any
        )
        .await,
        PaidClientError::Timeout { stage: "paid open" }
    );
    assert_eq!(
        stale_relays.proof_attempts(),
        0,
        "a stale source is rejected before reading object proofs",
    );
    assert_eq!(approvals.0.lock().unwrap().len(), 1);
    stale_relays.shutdown().await;
    let mut recovered = open_session(
        &options,
        &endpoint,
        owner.clone(),
        SessionOpenMode::Retained,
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
    assert_err!(
        open_session(&other, &endpoint, owner.clone(), SessionOpenMode::Retained).await,
        PaidClientError::NoRetainedChannel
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
    let job = tracked::job();
    let job_folder = root.path().join("job");
    job.save(&job_folder).await.unwrap();
    let endpoint = bind_paid_endpoint(client_transport).await.unwrap();
    // Release the interruption/replay poll frame before funding the next channel.
    let result = Box::pin(replay_paid_job(
        &options,
        &endpoint,
        &owner,
        &upstream,
        &job,
        &job_folder,
    ))
    .await;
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
    assert_eq!(upstream.calls(), 1);

    assert_eq!(
        approvals.0.lock().unwrap().len(),
        1,
        "a reopened channel never prompts again"
    );

    // The automatic open leaves the provider principal in its original coin.
    let earnings = holdings(&devnet, PROVIDER_OWNER.key()).await;
    assert_eq!(
        earnings.iter().filter(|(_, value)| *value == PRICE).count(),
        1,
        "EARNINGS: exactly the job price"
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
    // A kept quote is used only if it can still fund a channel. A session
    // opened with one that cannot asks for a fresh quote instead, which a
    // zero funding limit refuses and the real limits fund.
    use hellas_channel::model::acceptance::TermsRefusal;
    assert_err!(
        open_quoted(capped(&options, 0), &endpoint, &owner, &job, &later_quote).await,
        ExecutionError::Paid(PaidClientError::TermsRefused(TermsRefusal::Funding { .. }))
    );
    devnet.seal_through(quote.terms.horizon.get()).await;
    let mut second = sealing_while(
        &mut devnet,
        Duration::from_millis(100),
        open_quoted(options.clone(), &endpoint, &owner, &job, &quote),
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
    let second = open_session(&options, &endpoint, owner.clone(), SessionOpenMode::Any)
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

// Include submissions as they arrive. Let the heartbeat advance idle heights.
async fn wait_for_channel(
    devnet: &mut Devnet,
    edge: hellas_kernel::EdgeId,
    ready: impl Fn(&hellas_chain::WorkChannelSnapshot) -> bool,
) -> hellas_chain::Verified<hellas_chain::WorkChannelSnapshot> {
    let source = hellas_chain::WorkBlocks::new(devnet.validator_light_client(0));
    let node = devnet.full_node(0).clone();
    include_submissions(devnet, async {
        let mut finalized = node.finalized();
        loop {
            finalized.borrow_and_update();
            let snapshot = source
                .work_channel_snapshot(hellas_chain::WorkChannelQuery {
                    edge,
                    funding: Default::default(),
                })
                .await
                .unwrap()
                .unwrap();
            if ready(&snapshot) {
                break snapshot;
            }
            finalized.changed().await.expect("the node keeps running");
        }
    })
    .await
}

async fn provider_close_offline(
    devnet: &mut Devnet,
    mut session: PaidWorkSession,
    input: PreparedInvocation,
) {
    use hellas_chain::{WorkBlocks, work_view::WorkChannelQuery};
    let result = session
        .run_for_test(input, &empty_content(), None)
        .await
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
    let snapshot = source.work_channel_snapshot(query).await.unwrap().unwrap();
    let Some(pending) = snapshot.record() else {
        panic!("provider start opens an actual contest")
    };
    assert_eq!(
        pending.lanes[0], PRICE,
        "A can settle only B's certified cumulative while B is absent"
    );
    devnet
        .seal_through(pending.start_height + channel.payment_terms().timing.response)
        .await;
    wait_for_channel(devnet, channel.edge(), |snapshot| snapshot.edge().is_none()).await;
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
