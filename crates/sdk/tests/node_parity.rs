//! Buyer operations, live recovery, provider discovery and delivery.
use commonware_cryptography::{Hasher as _, Sha256};
use hellas_auth::authority::{PrincipalId, UnixMillis};
use hellas_auth::{Digest, ProducerSigningKey, PublicKey};
use hellas_authority::test_support as grant_fixture;
use hellas_chain::chain_dir::ChainDir;
use hellas_chain::genesis::{Chain, ChainProfile, CustomChainFile};
use hellas_channel::model::bundle::ChannelSetup;
use hellas_channel::model::offer::{PaidOffer, SignedPaidOffer};
use hellas_channel::model::setup::WorkChannelDescriptor;
use hellas_channel::test_support::context;
use hellas_channel::test_support::{all_files, channel as paid, software_enrollment};
use hellas_channel::work_store::channel::purchase::{PurchaseTerminal, PurchaseTracking};
use hellas_channel::work_store::{ChannelStore, SetupOrigin, SetupRecord, TerminalOutcome};
use hellas_kernel::{
    Auth, Authority, CoinDelegation, CoinId, Funding, List, MAX_PARTY_INPUTS, Parties, PartyAuth,
    PartyKeys, Secp256k1Verifier, Side, SoftPasskey,
};
use hellas_private::{Durability, StoreLocation};
use hellas_rpc::protocol::invocation::{InvocationPolicy, output};
use hellas_rpc::{Assurance, ContentRef, FetchContract, fetch::FetchTarget};
use hellas_sdk::client::ProviderAddress;
use hellas_sdk::engine::{self, ExecutionError, ExecutionTerms, Payment, PurchaseError, Stored};
use hellas_sdk::job::{Job, purchase_nonce};
use hellas_sdk::node::{
    Error, Node, NodeConfig, OperationId, PaidTarget, PaidTargetSpec, PurchaseIntent, RunOptions,
    Target, TargetSpec,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "node_parity/bindings.rs"]
mod bindings;
#[path = "support/grant_content.rs"]
#[allow(dead_code, reason = "shared with the content tests")]
mod grant_content;
#[path = "node_parity/live.rs"]
mod live;

// The executor re-executes this binary as its Catena compile child.
#[ctor::ctor(unsafe)]
fn catena_child() {
    if hellas_executor::child_main().unwrap() {
        std::process::exit(0);
    }
}

/// The private fetch fixture's request, and its response as text and as sent.
const CANARIES: [&str; 4] = [
    "private-input",
    "private-result",
    "cHJpdmF0ZS1pbnB1dA",
    "cHJpdmF0ZS1yZXN1bHQ",
];

fn profile() -> ChainProfile {
    named_profile(paid::network().as_str())
}

fn named_profile(name: &str) -> ChainProfile {
    let known = ChainProfile::known(Chain::Devnet);
    let mut genesis = known.genesis().clone();
    genesis.network_id = name.into();
    let mut trust = known.trust().clone();
    trust.network_id.clone_from(&genesis.network_id);
    custom(&genesis, trust)
}

fn custom(
    genesis: &impl serde::Serialize,
    mut trust: hellas_chain::genesis::TrustDocument,
) -> ChainProfile {
    let genesis_json = serde_json::to_string(genesis).unwrap();
    trust.genesis_sha256 = hex::encode(Sha256::hash(&[genesis_json.as_bytes()]));
    ChainProfile::custom(CustomChainFile {
        trust,
        validators: vec!["ws://unused.invalid".into()],
        genesis_json,
    })
    .unwrap()
}

#[tokio::test]
async fn minimal_home_and_listener_host_do_not_share_identity_by_accident()
-> Result<(), hellas_sdk::daemon::Error> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use grant_fixture::{node_key, passkey, principal};
    use hellas_auth::authority::{CredentialId, CredentialSecret, GrantId};
    use hellas_authority::model::grant::records::{Offer, SignedOffer};
    use hellas_channel::test_support::now;
    use hellas_client::grant::access_bundle::AccessBundle;
    use hellas_sdk::daemon;

    let dir = tempfile::tempdir()?;
    let home = StoreLocation::for_test(&dir.path().join("embedded"));
    let profile = profile();
    let minimal = NodeConfig::embedded(home.clone(), &profile, context())?;
    let node = Node::open(minimal).await?;
    node.shutdown().await?;
    assert!(!home.exists());

    let remote = software_enrollment(
        3,
        *iroh::SecretKey::from_bytes(&[3; 32]).public().as_bytes(),
    );
    let provider = ProviderAddress::of(&remote)?;
    let subject = principal(1).0;
    let signed = SignedOffer::sign(
        Offer {
            network: grant_fixture::network(),
            provider: remote,
            grant: grant_fixture::definition(GrantId([1; 16]), subject),
            generation: 0,
            sequence: 1,
            valid_until: UnixMillis(u64::MAX),
            addresses: vec![],
        },
        &principal(3).1,
    )?;
    let bundle = |subject, holder| AccessBundle {
        offers: vec![signed.clone()],
        authority: grant_fixture::authority(),
        authorization: GrantId([2; 16]),
        credential: CredentialSecret::from_parts(CredentialId([1; 16]), [2; 32]),
        subject,
        holder,
        expires: UnixMillis(u64::MAX),
        label: None,
    };
    let device = hellas_sdk::identity::create_for_test(&dir.path().join("device"), principal(1).1);
    let supplied =
        NodeConfig::from_identity(&device, Some(&passkey(1)), &home, &profile, context())?;
    let node = Node::open(supplied).await?;
    let resolve = |bundle| {
        node.resolve(TargetSpec::GrantBundle {
            bundle: Box::new(bundle),
            provider: Some(provider),
            resource: None,
            evaluator: None,
            assurance: Assurance::ProducerSigned,
            apple_policy: Default::default(),
            control_timeout: std::time::Duration::from_secs(10),
        })
    };
    let matched = resolve(bundle(subject, node_key(1))).await?;
    assert!(matches!(matched, Target::Grant(g) if g.provider() == provider));
    assert!(matches!(
        resolve(bundle(principal(2).0, node_key(1))).await,
        Err(hellas_sdk::node::Error::Identity(_))
    ));
    let wrong_device = resolve(bundle(subject, node_key(3))).await;
    assert!(matches!(wrong_device, Err(e) if e.to_string().contains("another node key")));
    node.shutdown().await?;
    assert!(!home.join("identity").exists());

    let home = StoreLocation::for_test(&dir.path().join("service"));
    let transport = iroh::SecretKey::from_bytes(&[4; 32]);
    let store = grant_fixture::common_node::bootstrap_node(
        &home.join("provider/authority"),
        grant_fixture::network(),
        Some(software_enrollment(2, *transport.public().as_bytes())),
        now(),
    )
    .await?;
    let node = hellas_authority::node::NodeCoordinator::new(store, context());
    let content = paid::content_store(&home).await;
    let chain = ChainDir::prepare(&home, &profile)?;
    let options = |endpoint| daemon::Options {
        home: home.clone(),
        chain: chain.clone(),
        transport: transport.clone(),
        endpoint: Some(endpoint),
        signer: Arc::new(principal(2).1),
        owner: Some(Arc::new(passkey(1))),
        settlement: hellas_kernel::Secp256k1Signer::from_secret_scalar([2; 32]).unwrap(),
        content: content.clone(),
        node: node.clone(),
        context: context(),
        remote_control: Default::default(),
        request_timeouts: Default::default(),
        discovery: false,
        prover: None,
    };
    let access = bundle(subject, node_key(2)).encode()?;
    let doc: hellas_sdk::daemon_config::Document = serde_json::from_value(json!({
        "listeners": {"work": {"kind":"iroh", "port":0, "backends":[]}},
        "backends": {
            "grant": {"kind":"grant","max_in_flight":1,"access":STANDARD.encode(access.as_slice())},
            "paid": {"kind":"paid","max_in_flight":1,"provider":provider.to_string(),"max_price":1}
        }
    }))?;
    let wrong = devnet::bind_paid_endpoint(device.transport_key.clone()).await?;
    let rejected = daemon::Core::open(options(wrong.clone()), doc.clone()).await;
    assert!(matches!(rejected, Err(e) if e.to_string().contains("endpoint identity")));
    wrong.close().await;
    let endpoint = devnet::bind_paid_endpoint(transport.clone()).await?;
    let core = daemon::Core::open(options(endpoint), doc).await?;
    let view = core.watch().0;
    assert_eq!(view.iroh_addresses["work"].id, transport.public());
    assert_eq!(view.backends.len(), 2);
    assert!(view.backends.iter().all(|b| !b.down), "{:?}", view.backends);
    let endpoints = core.transport_endpoints();
    assert_eq!(endpoints.len(), 2);
    let derived = hellas_auth::hash_tuple(
        "hellas.daemon.client-transport.v1",
        &[&transport.to_bytes()],
    );
    let consumer = iroh::SecretKey::from_bytes(derived.as_bytes()).public();
    assert_ne!(consumer, transport.public());
    assert_ne!(consumer, device.transport_key.public());
    assert!(endpoints.iter().any(|e| e.id() == consumer));
    core.shutdown().await?;
    assert!(endpoints.iter().all(iroh::Endpoint::is_closed));
    node.close().await;
    content.close().await;
    Ok(())
}

/// Every path with its mode, modification time and file contents.
type Tree = BTreeMap<PathBuf, (u32, std::time::SystemTime, Vec<u8>)>;
fn tree(root: &Path) -> Tree {
    fn add(path: &Path, out: &mut Tree) {
        let metadata = path.metadata().unwrap();
        let bytes = if metadata.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                add(&entry.unwrap().path(), out);
            }
            Vec::new()
        } else {
            std::fs::read(path).unwrap()
        };
        let mode = metadata.permissions().mode() & 0o777;
        out.insert(path.into(), (mode, metadata.modified().unwrap(), bytes));
    }
    let mut out = BTreeMap::new();
    add(root, &mut out);
    out
}

fn contains(bytes: &[u8], canary: &str) -> bool {
    bytes
        .windows(canary.len())
        .any(|at| at == canary.as_bytes())
}

fn mentions_private_bytes(root: &Path) -> bool {
    all_files(root).iter().any(|path| {
        let bytes = std::fs::read(path).unwrap();
        CANARIES.iter().any(|canary| contains(&bytes, canary))
    })
}

/// One finalized channel, funded by coins only it uses.
struct PaidChannel {
    revisions: [ChannelSetup; 3],
    descriptor: WorkChannelDescriptor,
}

impl PaidChannel {
    fn new(coin: CoinId, invocation_policy: InvocationPolicy, buyer: PartyKeys) -> Self {
        let coins = |id| List::take([id; MAX_PARTY_INPUTS], 1);
        let other = CoinId::from_bytes(*Digest::hash(&coin.to_bytes()).as_bytes());
        let funding = Funding::new(coins(coin), coins(other));
        let mut payment_terms = paid::payment_terms();
        payment_terms.parties = Parties::new(buyer, payment_terms.parties.get(Side::B));
        let offer = ChannelSetup::offer(paid::network(), funding, payment_terms).unwrap();
        let sign = |setup: &ChannelSetup, side, signer: hellas_kernel::Secp256k1Signer| {
            let consent = setup.consent(side, Authority::Signer);
            let auth = PartyAuth::signer(Auth::native(signer.sign(consent)));
            setup.clone().sign(side, auth).unwrap()
        };
        let buyer = sign(&offer, Side::A, paid::client());
        let both = sign(&buyer, Side::B, paid::provider());
        let mut policy = paid::provider_policy();
        policy.invocation_policy = invocation_policy;
        let descriptor = policy.admit(both.edge(), payment_terms).unwrap();
        Self {
            revisions: [offer, buyer, both],
            descriptor,
        }
    }

    fn origin(&self) -> SetupOrigin {
        SetupOrigin {
            edge: self.descriptor.channel().edge(),
            height: 0,
            payload: paid::payload_at(0),
        }
    }
}

fn job(name: &str) -> Job {
    let resource = grant_fixture::chat_resource("https://example.com", 8);
    let request = grant_fixture::http_body(&resource, name.as_bytes());
    http_job(FetchTarget::Generic, paid::PRICE, &request)
}

fn http_job(target: FetchTarget, price: u64, request: &impl serde::Serialize) -> Job {
    Job::fetch(
        target,
        price,
        FetchContract::http().unwrap(),
        "http".into(),
        "fetch".into(),
        serde_json::to_vec(request).unwrap(),
        Assurance::ProducerSigned,
    )
    .unwrap()
}

#[path = "support/paid.rs"]
pub mod devnet;
#[path = "node_parity/funding.rs"]
mod funding;

async fn paid_target(node: &Node, chain: ChainDir, provider: ProviderAddress) -> PaidTarget {
    let spec = PaidTargetSpec::new(
        chain,
        provider,
        vec![],
        Assurance::ProducerSigned,
        Default::default(),
        paid::PRICE,
        Default::default(),
        None,
        None,
    );
    let Target::Paid(target) = node
        .resolve(TargetSpec::Paid(Box::new(spec)))
        .await
        .unwrap()
    else {
        panic!("a paid target");
    };
    target
}

/// A buyer whose home has never bought anything.
struct Buyer {
    root: PathBuf,
    node: Node,
    owner: PrincipalId,
}

impl Buyer {
    async fn fresh() -> (tempfile::TempDir, Self) {
        let dir = tempfile::tempdir().unwrap();
        let buyer = Self::new(dir.path()).await;
        (dir, buyer)
    }

    async fn new(root: &Path) -> Self {
        let home = StoreLocation::from_home(root, Durability::Crash);
        let config = NodeConfig::embedded(home, &profile(), context()).unwrap();
        let passkey = hellas_sdk::identity::principal(root).unwrap();
        let owner = PublicKey::P256(passkey.party_key().to_bytes());
        Self {
            root: root.to_owned(),
            node: Node::open(config).await.unwrap(),
            owner: PrincipalId::from_public_key(owner).unwrap(),
        }
    }

    async fn connect(&self) -> (live::Seller, live::Client) {
        let seller = Box::pin(live::Seller::start(self)).await;
        let client = Box::pin(seller.connect(self)).await;
        (seller, client)
    }

    fn chain(&self) -> ChainDir {
        let home = StoreLocation::from_home(&self.root, Durability::Crash);
        ChainDir::prepare(&home, &profile()).unwrap()
    }

    async fn select(
        &self,
        provider: ProviderAddress,
        job: &Job,
        intent: PurchaseIntent,
    ) -> Result<OperationId, Error> {
        let target = paid_target(&self.node, self.chain(), provider).await;
        self.node.select_paid(&target, job, intent).await
    }

    fn path(&self, provider: ProviderAddress, job: &Job, id: OperationId) -> Stored {
        Stored::paid(&self.chain(), provider, self.owner, job, id.to_bytes())
    }

    /// Record proof that a reserved job expired before acceptance.
    async fn expire(&self, provider: ProviderAddress, job: &Job, id: OperationId) {
        let path = self.path(provider, job, id);
        let mut record = path.record().await.unwrap();
        record.bound = 1;
        record.channel = Some(vec![1; 32]);
        record.setup = Some(vec![2; 32]);
        record.nonce = Some(u64::MAX.to_be_bytes().into());
        record.request = Some(vec![3; 32]);
        record.work = Some(vec![4; 32]);
        record.disposition = Some(0);
        path.seed(&record).await;
        assert_eq!(path.record().await.unwrap(), record);
    }
}

fn purchase_error<T>(result: Result<T, Error>) -> PurchaseError {
    match execution_error(result) {
        ExecutionError::Purchase(error) => error,
        error => panic!("{error:?}"),
    }
}

use PurchaseIntent::{BuyAgain, ContinueOrStart};

#[tokio::test]
async fn concurrent_submit_same_id_has_one_winner_and_conflicts_on_changed_terms() {
    let (_dir, buyer) = Buyer::fresh().await;
    let (job, provider) = (job("one"), live::address());
    let id = OperationId::generate().unwrap();
    let path = buyer.path(provider, &job, id);
    let (seller, client) = buyer.connect().await;
    let client = tokio::sync::Mutex::new(client);
    let start = tokio::sync::Barrier::new(8);
    // Every contender opens its own connection and submits if it gets the ID.
    // A successful submission holds its lease until all contenders finish.
    let requests = (0..8).map(|_| async {
        start.wait().await;
        let mut attempt = match path.open().await {
            Ok(attempt) => attempt,
            Err(ExecutionError::Purchase(PurchaseError::Busy)) => return None,
            Err(error) => panic!("{error:?}"),
        };
        client.lock().await.submit(&job, &mut attempt).await;
        Some(attempt)
    });
    let submitted = futures::future::join_all(requests).await;
    assert_eq!(submitted.into_iter().flatten().count(), 1);
    seller.check(1).await;
    client.into_inner().close().await;
    seller.close().await;

    let before = path.record().await;
    let elsewhere = ProviderAddress {
        node: iroh::SecretKey::from_bytes(&[3; 32]).public(),
        ..provider
    };
    let other = self::job("two");
    let input = |job: &Job| (job.digest(), job.input().tracking_digest());
    for (path, (job, input), price) in [
        (buyer.path(provider, &other, id), input(&other), job.price()),
        (path.clone(), (job.digest(), input(&other).1), job.price()),
        (path.clone(), input(&job), job.price() + 1),
        (buyer.path(elsewhere, &job, id), input(&job), job.price()),
    ] {
        assert!(matches!(
            path.expecting(job, input, price).reopen().await,
            Err(ExecutionError::Purchase(PurchaseError::Identity))
        ));
    }
    let other = buyer.path(provider, &other, id).open().await;
    assert!(matches!(
        other,
        Err(ExecutionError::Purchase(PurchaseError::Identity))
    ));
    assert_eq!(path.record().await, before);
    drop(path.open().await.unwrap());
}

#[tokio::test]
async fn identical_jobs_with_distinct_ids_are_distinct_purchases() {
    let (_dir, buyer) = Buyer::fresh().await;
    let (job, provider) = (job("same bytes"), live::address());
    let first = buyer.select(provider, &job, ContinueOrStart).await.unwrap();
    let second = buyer.select(provider, &job, BuyAgain).await.unwrap();
    assert_ne!(first, second);
    // The provider sees two requests even at one channel nonce, because each
    // purchase signs with its own seed.
    let request = async |id| {
        let record = buyer.path(provider, &job, id).record().await.unwrap();
        let seed: [u8; 32] = record.seed.unwrap().try_into().unwrap();
        purchase_nonce(job.digest(), Digest::hash(b"channel"), 1, Some(&seed))
    };
    assert_ne!(request(first).await, request(second).await);
    let open = async |id| buyer.path(provider, &job, id).reopen().await.unwrap();
    // Neither purchase waits for the other.
    let (mut one, mut two) = (open(first).await, open(second).await);
    let (seller, mut client) = buyer.connect().await;
    let first_work = client.submit(&job, &mut one).await.work_id;
    let second_work = client.submit(&job, &mut two).await.work_id;
    assert_ne!(first_work, second_work);
    assert_eq!(seller.check(2).await.unwrap().work_id, second_work);
    client.close().await;
    seller.close().await;
    assert_eq!(first.to_string().parse::<OperationId>().unwrap(), first);
}

#[tokio::test]
async fn lost_ack_recovers_original_bytes_without_a_new_charge() {
    Box::pin(live::interruptions()).await;
}

#[tokio::test]
async fn two_process_default_selection_reserves_once_and_buy_again_advances() {
    Box::pin(live::selection_race()).await;
}

#[tokio::test]
async fn find_paid_recovers_unique_purchase_across_providers_and_rejects_ambiguity()
-> Result<(), Error> {
    let (_dir, buyer) = Buyer::fresh().await;
    let (job, first) = (job("found"), live::address());
    let second = ProviderAddress {
        node: iroh::SecretKey::from_bytes(&[3; 32]).public(),
        ..first
    };
    assert_eq!(buyer.node.find_paid(&job).await?, None);
    assert!(!buyer.chain().as_path().exists(), "finding writes nothing");

    let id = buyer.select(first, &job, ContinueOrStart).await?;
    assert_eq!(buyer.node.find_paid(&job).await?, Some((id, first)));
    assert_eq!(buyer.node.find_paid(&self::job("other")).await?, None);
    // A terminal purchase is still the answer to a retry.
    let (seller, mut client) = buyer.connect().await;
    let mut attempt = buyer.path(first, &job, id).reopen().await.unwrap();
    let live = client.submit(&job, &mut attempt).await;
    seller.check(1).await;
    client.close().await;
    seller.close().await;
    drop(attempt);
    assert_eq!(buyer.node.find_paid(&job).await?, Some((id, first)));
    let mut replay = buyer.node.resume(id).await?;
    let replay = replay.result().await?;
    assert_eq!(
        (replay.work_id, &replay.transcript),
        (live.work_id, &live.transcript)
    );

    let elsewhere = buyer.select(second, &job, ContinueOrStart).await?;
    for _ in 0..2 {
        assert!(matches!(
            purchase_error(buyer.node.find_paid(&job).await),
            PurchaseError::Ambiguous
        ));
    }
    // One that expired unaccepted no longer competes, and may be replaced.
    let expired = buyer.select(first, &job, BuyAgain).await?;
    buyer.expire(first, &job, expired).await;
    assert_eq!(buyer.node.find_paid(&job).await?, Some((elsewhere, second)));
    buyer.expire(second, &job, elsewhere).await;
    assert_eq!(buyer.node.find_paid(&job).await?, None);
    let next = buyer.select(first, &job, ContinueOrStart).await?;
    assert_ne!(next, expired);

    // Refuse a purchase on other terms, and one that nothing selects.
    let path = buyer.path(first, &job, next);
    let mut record = path.record().await.unwrap();
    record.price = Some((job.price() + 1).to_be_bytes().into());
    path.seed(&record).await;
    let unselected = self::job("unselected");
    let path = buyer.path(second, &unselected, OperationId::generate().unwrap());
    drop(path.open().await.unwrap());
    use std::mem::discriminant as kind;
    for (job, provider, wanted) in [
        (&job, first, PurchaseError::Identity),
        (&unselected, second, PurchaseError::Unselected),
    ] {
        let check = |error: PurchaseError| assert_eq!(kind(&error), kind(&wanted), "{error}");
        check(purchase_error(buyer.node.find_paid(job).await));
        for intent in [ContinueOrStart, BuyAgain] {
            check(purchase_error(buyer.select(provider, job, intent).await));
        }
    }
    Ok(())
}
// Native callers, each holding only a public `Node` and its `Operation`s.
use hellas_client::grant::GrantTransport;
use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent, OutputEvent};
use hellas_sdk::node::{CancelOutcome, Completed, Event, Terminal};

/// The principal's node at `root`, which holds no chain state yet.
async fn native_node(root: &Path, device: &ProducerSigningKey) -> Node {
    std::fs::create_dir_all(root).unwrap();
    hellas_sdk::identity::create_for_test(&root.join("identity"), device.clone());
    node_on(root, &profile()).await
}

async fn node_on(home: &Path, profile: &ChainProfile) -> Node {
    let identity = hellas_sdk::identity::load_existing(&home.join("identity")).unwrap();
    on_device(&identity, home, profile).await
}

async fn on_device(
    identity: &hellas_client::identity::LocalIdentity,
    home: &Path,
    profile: &ChainProfile,
) -> Node {
    let location = StoreLocation::from_home(home, Durability::Crash);
    let owner = hellas_channel::test_support::passkey(1);
    let config = NodeConfig::from_identity(identity, Some(&owner), &location, profile, context());
    Node::open(config.unwrap()).await.unwrap()
}

/// A grant provider, and the node of the principal it granted.
struct Granted {
    provider: grant_content::Fixture,
    node: Node,
    job: Job,
}

impl Granted {
    async fn new() -> Self {
        let provider = grant_content::Fixture::with_reply(false, None).await;
        let policy = &provider.grant.policies[0];
        let body = br#"{"model":"fixture","input":"private-input","max_tokens":8}"#;
        let request = grant_fixture::http_body(policy.http().unwrap(), body);
        let target = FetchTarget::Resource {
            resource: policy.resource,
            operation: 0,
        };
        let job = http_job(target, 0, &request);
        let node = native_node(
            &provider.root.path().join("home"),
            &grant_fixture::principal(1).1,
        )
        .await;
        Self {
            provider,
            node,
            job,
        }
    }

    fn home(&self) -> PathBuf {
        self.provider.root.path().join("home")
    }

    fn target(&self) -> Target {
        self.target_in(&self.home())
    }

    fn journals(root: &Path) -> StoreLocation {
        let principal = grant_fixture::principal(1).0;
        StoreLocation::for_test(root)
            .child(hellas_client::grant::data_root(root, &principal).unwrap())
            .child("channels")
    }

    /// The same access, with its channels kept under `root`.
    fn target_in(&self, root: &Path) -> Target {
        let mut options = self.provider.options(vec![]);
        options.journal_root = Self::journals(root);
        let service = GrantTransport::Local(self.provider.service.clone().into());
        Target::grant_from_parts(self.provider.grant.policies[0].clone(), options, service)
    }

    async fn select(&self, file: Option<&Path>) -> Result<OperationId, Error> {
        let Target::Grant(grant) = self.target() else {
            unreachable!()
        };
        self.node.select_grant(&grant, &self.job, file).await
    }

    async fn submit(&self) -> hellas_sdk::node::Operation {
        let id = self.select(None).await.unwrap();
        let submitted = self.node.submit(id, self.target(), self.job.clone());
        submitted.await.unwrap()
    }

    fn calls(&self) -> usize {
        self.provider
            .calls
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the finished work `id` was reported, with its other facts fixed.
    async fn reported(&self, id: OperationId) -> bool {
        let facts = self.node.operation(id).await.unwrap().unwrap();
        assert_eq!((facts.terminal, self.calls()), (Terminal::Verified, 1));
        assert!(facts.result_available);
        facts.reported
    }
}

fn http_events(completed: &Completed) -> Vec<HttpResponseEvent> {
    let events = hellas_rpc::protocol::invocation::fetch::http_events(&completed.output);
    events.unwrap().map(Result::unwrap).collect()
}

#[tokio::test]
async fn short_lived_and_daemon_calls_preserve_the_same_work_facts() {
    use futures::StreamExt as _;
    use hellas_gateway::{WorkEvent, WorkExecutionBackend as _, WorkFetchRequest, jobs};
    // Equivalent providers, so neither caller can lean on the other's work.
    let (short, daemon) = (Granted::new().await, Granted::new().await);

    let mut operation = short.submit().await;
    let mut streamed = Vec::new();
    let mut accepted = None;
    let done = loop {
        match operation.next().await.unwrap().unwrap() {
            Event::Accepted(work) => assert_eq!(accepted.replace(work), None),
            Event::Output(prefix) => {
                assert_eq!(prefix.work, accepted);
                streamed.push(prefix.envelope);
            }
            Event::Completed(done) => break done,
        }
    };
    assert!(operation.next().await.unwrap().is_none());
    assert_eq!(accepted, Some(done.work_id));
    // The stream carries every envelope but the terminal, which completion is.
    let mut signed =
        hellas_channel::model::work::decode_transcript(&done.transcript, 1 << 20).unwrap();
    signed.pop().unwrap();
    assert!(streamed == signed);
    assert!(!short.reported(operation.id()).await);
    operation.report_delivered().await.unwrap();
    assert!(short.reported(operation.id()).await);

    let entry = hellas_sdk::BackendEntry {
        target: Ok(daemon.target()),
        evaluator: None,
        max_in_flight: std::num::NonZeroUsize::MIN,
    };
    let gateway = hellas_sdk::ExecutorGateway::new(
        [("friend".into(), entry)].into(),
        Arc::new(grant_fixture::principal(1).1),
        context(),
    );
    let request = gateway.jobs.admit(&jobs::Request {
        origin: jobs::Origin::Local,
        method: "POST".into(),
        path: "/test".into(),
    });
    let hellas_sdk::job::JobInput::Fetch { request: body, .. } = daemon.job.input() else {
        unreachable!()
    };
    let body = WorkFetchRequest {
        service: "http".into(),
        method: "fetch".into(),
        body: body.clone(),
    };
    let mut stream = gateway.fetch("friend", request.unwrap(), body).unwrap();
    let (mut provider, mut work, mut events, mut transcript) = (None, None, vec![], vec![]);
    while let Some(event) = stream.next().await {
        match event.unwrap() {
            WorkEvent::Accepted(by) => {
                provider = Some(by.provider);
                work = Some(Digest::from_bytes(by.commitment_id));
            }
            WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(event))) => {
                events.push(event);
            }
            WorkEvent::Output(event) => assert!(event.terminal().is_some()),
            WorkEvent::Transcript(bytes) => transcript = bytes,
        }
    }
    // Each caller got one signed answer for one execution, and neither paid.
    assert_eq!(events, http_events(&done));
    assert_eq!(provider, Some(done.provider_key));
    assert_ne!(work, Some(done.work_id), "each request is its own work");
    assert_eq!(done.output.outcome, output::Outcome::Succeeded);
    assert!(done.paid.is_none());
    assert!(!transcript.is_empty());
    assert_eq!((short.calls(), daemon.calls()), (1, 1));
    // The daemon's HTTP reader is not an operation, so it leaves no record.
    let fresh = daemon.select(None).await.unwrap();
    let facts = daemon.node.operation(fresh).await.unwrap().unwrap();
    assert_eq!(facts.terminal, Terminal::Unknown);
    gateway.drain().await.unwrap();
}

#[tokio::test]
async fn dropped_result_does_not_report_delivery() -> Result<(), Error> {
    let granted = Granted::new().await;
    let mut operation = granted.submit().await;
    let id = operation.id();
    // Nothing was handed over yet, so nothing can be acknowledged.
    assert!(matches!(
        operation.report_delivered().await,
        Err(Error::Undelivered)
    ));
    drop(operation);
    // The detached work still finishes, and its reader never saw it.
    loop {
        match granted.node.resume(id).await {
            Err(Error::Execution(error))
                if matches!(*error, ExecutionError::Purchase(PurchaseError::Busy)) =>
            {
                tokio::task::yield_now().await;
            }
            resumed => break drop(resumed.unwrap()),
        }
    }
    assert!(!granted.reported(id).await);

    // A failed sink returns before it acknowledges anything.
    let mut operation = granted.node.resume(id).await?;
    let original = operation.result().await?;
    let missing = granted.provider.root.path().join("missing/result");
    assert!(std::fs::write(missing, &original.transcript).is_err());
    // This handle is the only writer until it goes.
    assert!(matches!(
        purchase_error(granted.node.resume(id).await),
        PurchaseError::Busy
    ));
    drop(operation);
    assert!(!granted.reported(id).await);

    // Repeating the job hands over the same result, and one reader keeps it.
    let mut operation = granted.submit().await;
    assert_eq!(operation.id(), id);
    let again = operation.result().await?;
    assert_eq!(
        (again.work_id, &again.transcript),
        (original.work_id, &original.transcript)
    );
    assert!(matches!(operation.result().await, Err(Error::Consumed)));
    assert_eq!(operation.cancel().await?, CancelOutcome::AlreadyTerminal);
    for _ in 0..2 {
        operation.report_delivered().await?;
        assert!(granted.reported(id).await);
    }
    drop(operation);
    granted.node.purge_result(id).await?;
    let facts = granted.node.operation(id).await?.unwrap();
    assert!(facts.reported && !facts.result_available);
    // The purged result is known to be gone without opening the grant again.
    granted.provider.service.shutdown().await.unwrap();
    assert!(unavailable(granted.submit().await.result().await));
    Ok(())
}

fn execution_error<T>(result: Result<T, Error>) -> ExecutionError {
    match result.err().unwrap() {
        Error::Execution(error) => *error,
        error => panic!("{error:?}"),
    }
}

fn unavailable<T>(result: Result<T, Error>) -> bool {
    matches!(execution_error(result), ExecutionError::ResultUnavailable)
}

#[tokio::test]
async fn a_discarded_result_keeps_only_its_facts() -> Result<(), Error> {
    let granted = Granted::new().await;
    let submit = |id, discard_result| {
        let options = RunOptions {
            discard_result,
            ..Default::default()
        };
        granted
            .node
            .submit_with(id, granted.target(), granted.job.clone(), options)
    };
    let id = OperationId::generate().unwrap();
    let mut operation = submit(id, true).await?;
    operation.result().await?;
    operation.report_delivered().await?;
    drop(operation);
    let facts = granted.node.operation(id).await?.unwrap();
    assert_eq!(facts.terminal, Terminal::Verified);
    assert!(facts.reported && !facts.result_available);
    assert!(unavailable(granted.node.resume(id).await));
    // Asking to retain it later cannot bring it back or run it again.
    assert!(unavailable(submit(id, false).await?.result().await));
    assert_eq!(granted.calls(), 1);
    // Selecting reserves a retained result, which a retry may not relax.
    let kept = granted.select(None).await?;
    assert!(matches!(
        purchase_error(submit(kept, true).await),
        PurchaseError::Identity
    ));
    Ok(())
}

#[tokio::test]
async fn one_id_names_only_one_kind_of_operation() {
    let granted = Granted::new().await;
    let (node, job) = (&granted.node, job("either kind"));
    let location = StoreLocation::for_test(&granted.home());
    let chain = ChainDir::prepare(&location, &profile()).unwrap();
    // Grants are shared by the home's profiles, each with its own purchases.
    let another = named_profile("another-network");
    let elsewhere = node_on(&granted.home(), &another).await;
    let another = ChainDir::prepare(&location, &another).unwrap();
    let ask = |id| node.submit(id, granted.target(), granted.job.clone());
    let mut ids = Vec::new();
    for (buyer, chain) in [(&elsewhere, &another), (node, &chain)] {
        let paid = paid_target(buyer, chain.clone(), live::address()).await;
        let buy = |id| buyer.submit(id, Target::Paid(paid.clone()), job.clone());
        ids = [(); 3].map(|()| OperationId::generate().unwrap()).to_vec();

        let paid = buy(ids[0]).await.unwrap();
        let grant = ask(ids[1]).await.unwrap();
        let (winner, refused) = match tokio::join!(buy(ids[2]), ask(ids[2])) {
            (Ok(held), Err(error)) | (Err(error), Ok(held)) => (held, error),
            _ => panic!("exactly one operation may reserve an ID"),
        };
        for loser in [ask(ids[0]).await, buy(ids[1]).await, Err(refused)] {
            assert!(matches!(loser, Err(Error::Identity(_))));
        }
        for (id, mut held) in ids.iter().zip([paid, grant, winner]) {
            held.cancel().await.unwrap();
            let _ = held.result().await;
            drop(held);
            assert!(buyer.operation(*id).await.unwrap().is_some());
        }
    }

    // Deliberately corrupt the catalogs by assigning a purchase the grant ID.
    let owner = grant_fixture::principal(1).0;
    let purchase = Stored::paid(&chain, live::address(), owner, &job, ids[1].to_bytes());
    drop(purchase.open().await.unwrap());
    let id = ids[1];
    let ambiguous = |error| assert!(matches!(error, PurchaseError::Identity));
    ambiguous(purchase_error(ask(id).await));
    // Both profiles see the same grant and must refuse to act on it.
    for owner in [node, &elsewhere] {
        ambiguous(purchase_error(owner.operation(id).await));
        ambiguous(purchase_error(owner.resume(id).await));
    }
    ambiguous(purchase_error(elsewhere.purge_result(id).await));
}

/// Fill `paths` with what a crash left of a catalog: an empty file, SQLite's
/// first page, or SQLx's own table still in the log. SQLite sizes the log's
/// `index` in steps, so a crash can also leave it that short.
async fn interrupt_catalogs(paths: &[&Path], tables: Option<bool>, index: Option<usize>) {
    use sqlx::{Connection as _, migrate::Migrate as _};
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("operations.sqlite");
    std::fs::write(&source, []).unwrap();
    let mut writer = None;
    if let Some(tables) = tables {
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&source)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);
        let mut db = sqlx::SqliteConnection::connect_with(&options)
            .await
            .unwrap();
        if tables {
            db.ensure_migrations_table("_sqlx_migrations")
                .await
                .unwrap();
        }
        writer = Some(db);
    }
    for path in paths {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for file in all_files(dir.path()) {
            let name = file.file_name().unwrap();
            std::fs::copy(&file, path.with_file_name(name)).unwrap();
        }
        if let Some(length) = index {
            std::fs::write(path.with_extension("sqlite-shm"), vec![0; length]).unwrap();
        }
    }
    drop(writer);
}

#[tokio::test]
async fn submit_repairs_an_interrupted_catalog_beside_any_other() {
    let another = named_profile("another-network");
    for (tables, index) in [
        (None, None),
        (Some(false), None),
        (Some(true), None),
        (Some(false), Some(0)),
        (Some(false), Some(3)),
    ] {
        for paid_first in [true, false] {
            let granted = Granted::new().await;
            let location = StoreLocation::for_test(&granted.home());
            let chain = ChainDir::prepare(&location, &profile()).unwrap();
            let sibling = ChainDir::prepare(&location, &another).unwrap();
            let grants = Granted::journals(&granted.home());
            let [own, sibling, grants] = [chain.client(), sibling.client(), grants]
                .map(|root| root.join("operations.sqlite"));
            interrupt_catalogs(&[&own, &sibling, &grants], tables, index).await;

            // The first repairs its own catalog beside two interrupted ones,
            // and the second repairs its own beside the first's valid one.
            let node = &granted.node;
            let paid = Target::Paid(paid_target(node, chain, live::address()).await);
            let mut submissions = [
                (paid.clone(), job("interrupted")),
                (granted.target(), granted.job.clone()),
            ];
            if !paid_first {
                submissions.reverse();
            }
            let mut ids = Vec::new();
            for (target, job) in submissions {
                let id = OperationId::generate().unwrap();
                let mut held = node.submit(id, target, job).await.unwrap();
                held.cancel().await.unwrap();
                let _ = held.result().await;
                ids.push(id);
            }
            for id in ids {
                assert!(node.operation(id).await.unwrap().is_some());
            }

            // Any object of another schema is damage, even beside a valid catalog.
            use sqlx::Connection as _;
            let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&sibling);
            let mut db = sqlx::SqliteConnection::connect_with(&options)
                .await
                .unwrap();
            #[expect(clippy::disallowed_methods, reason = "a foreign schema object")]
            sqlx::raw_sql("CREATE TABLE unrelated(value INTEGER)")
                .execute(&mut db)
                .await
                .unwrap();
            db.close().await.unwrap();
            let refused = node
                .submit(OperationId::generate().unwrap(), paid, job("damaged"))
                .await;
            assert!(matches!(
                purchase_error(refused),
                PurchaseError::Incompatible(path) if path == sibling
            ));
        }
    }
}

#[tokio::test]
async fn grant_replay_binds_its_device_and_the_evidence_a_job_asks_for() -> Result<(), Error> {
    let granted = Granted::new().await;
    let mut operation = granted.submit().await;
    let id = operation.id();
    let done = operation.result().await?;
    drop(operation);
    // This access was never resolved, so only the saved record can answer.
    let mut pinned = granted.job.clone();
    pinned.require_apple_cdhash = Some(vec![[0xab; 32].into()]);
    assert!(matches!(
        execution_error(granted.node.resume_with(id, pinned).await),
        ExecutionError::InsufficientEvidence
    ));
    let mut replay = granted.node.resume_with(id, granted.job.clone()).await?;
    assert_eq!(replay.result().await?.transcript, done.transcript);
    drop(replay);

    let device = granted.provider.root.path().join("device");
    let identity = hellas_sdk::identity::create_for_test(&device, grant_fixture::principal(3).1);
    let other = on_device(&identity, &granted.home(), &profile()).await;
    for refused in [
        other.resume(id).await,
        other.resume_with(id, granted.job.clone()).await,
    ] {
        assert!(matches!(execution_error(refused), ExecutionError::Identity));
    }
    assert!(!granted.reported(id).await);
    Ok(())
}

/// The working directory of a child that names its attempt by a bare file name.
const BARE: &str = "HELLAS_BARE_ATTEMPT_CHILD";

#[tokio::test]
async fn grant_attempt_selectors_allow_bare_file_names() {
    let granted = Granted::new().await;
    if std::env::var_os(BARE).is_some() {
        let id = granted.select(Some(Path::new("ticket"))).await.unwrap();
        assert_eq!(std::fs::read_to_string("ticket").unwrap(), id.to_string());
        assert_eq!(granted.select(Some(Path::new("ticket"))).await.unwrap(), id);
        return;
    }
    let home = granted.home();
    let file = home.join("grants/attempt");
    let id = granted.select(Some(&file)).await.unwrap();
    assert!(granted.node.operation(id).await.unwrap().is_some());

    let work = granted.provider.root.path().join("work");
    std::fs::create_dir(&work).unwrap();
    let name = "grant_attempt_selectors_allow_bare_file_names";
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name])
        .env(BARE, "1")
        .current_dir(&work)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(work.join("ticket").exists());
}

#[tokio::test]
async fn grants_keep_their_channels_in_their_own_home() {
    let granted = Granted::new().await;
    let elsewhere = granted.provider.root.path().join("elsewhere");
    let target = granted.target_in(&elsewhere);
    let Target::Grant(grant) = &target else {
        unreachable!()
    };
    let id = OperationId::generate().unwrap();
    let (node, job) = (&granted.node, &granted.job);
    assert!(matches!(
        node.select_grant(grant, job, None).await,
        Err(Error::Identity(_))
    ));
    assert!(matches!(
        node.submit(id, target, job.clone()).await,
        Err(Error::Identity(_))
    ));
    assert!(!elsewhere.exists() && !granted.home().join("grants").exists());
    assert_eq!(granted.calls(), 0);
}

#[tokio::test]
async fn local_cli_keeps_purchase_history_and_result_storage_empty() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let directory = tempfile::tempdir().unwrap();
    let node = native_node(directory.path(), &grant_fixture::principal(1).1).await;
    let before = tree(directory.path());
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let serving = tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        let (body, length) = (CANARIES[1], CANARIES[1].len());
        let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}");
        socket.write_all(reply.as_bytes()).await.unwrap();
    });
    let configured = json!({
        "max_in_flight": 1, "kind": "fetch", "service": "http", "method": "fetch",
        "upstream": {
            "kind": "http", "allowed_hosts": ["127.0.0.1"], "plain_http_hosts": ["127.0.0.1"],
            "allow_private_addresses": true,
        },
    });
    let request = json!({
        "url": format!("http://127.0.0.1:{port}/{}", CANARIES[0]), "method": "GET",
        "headers": [], "body_base64": "", "tls": null, "max_response_bytes": 4096,
    });
    let job = http_job(FetchTarget::Generic, 0, &request);
    let spec = TargetSpec::Fetch {
        configured: Box::new(serde_json::from_value(configured).unwrap()),
    };
    let target = node.resolve(spec).await.unwrap();
    let id = OperationId::generate().unwrap();
    let mut operation = node.submit(id, target, job.clone()).await.unwrap();
    let done = operation.result().await.unwrap();
    assert!(done.paid.is_none());
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(CANARIES[1]);
    assert!(http_events(&done).contains(&HttpResponseEvent::Body { base64: body }));
    operation.report_delivered().await.unwrap();
    serving.await.unwrap();

    assert!(node.operation(id).await.unwrap().is_none());
    assert_eq!(node.find_paid(&job).await.unwrap(), None);
    drop(operation);
    node.shutdown().await.unwrap();
    assert!(
        tree(directory.path()) == before,
        "local work wrote a record"
    );
}

#[cfg(feature = "compute")]
#[tokio::test]
async fn local_compute_child_and_direct_executor_agree_on_output() {
    use hellas_channel::work::{Admitted, WorkBackend as _, admission::*};
    use hellas_executor::{Executor, ExecutorSpawnConfig, GpuConfig, GpuDialect, catena::Gpu};
    use hellas_rpc::protocol::invocation::{self, compute::*};
    use hellas_store::content::{LocalStore, Scope};

    const CACHE: &str = "CATENA_GPU_CACHE_DIR";
    let Some(cache) = std::env::var_os(CACHE) else {
        let cache = tempfile::tempdir().unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "local_compute_child_and_direct_executor_agree_on_output",
                "--nocapture",
            ])
            .envs([("CATENA_GPU_CACHE", "1"), ("CATENA_HEX_CACHE", "1")])
            .env(CACHE, cache.path())
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        eprint!("{}", String::from_utf8_lossy(&child.stderr));
        return;
    };
    let directory = tempfile::tempdir().unwrap();
    let node = native_node(directory.path(), &grant_fixture::principal(1).1).await;
    let content = paid::content_store(&directory.path().join("content")).await;
    content.finish_recovery().await.unwrap();
    // A host whose GPU opens must run the program. Any other compiles it only.
    let opened = [GpuDialect::Hip, GpuDialect::Cuda].map(Gpu::open);
    let supported = opened.iter().any(Result::is_ok);
    let device = opened.into_iter().flatten().next().unwrap_or(Gpu {
        dialect: GpuDialect::Hip,
        ordinal: 0,
        arch: "gfx1151".into(),
    });
    let evaluator = device.evaluator();
    let gpu = GpuConfig::new(device);
    let key = grant_fixture::principal(1).1;
    let mut config = ExecutorSpawnConfig::new(Arc::new(key.clone()), Default::default());
    config.gpu_config = Some(gpu.clone());
    let context = context();
    let direct = Executor::spawn_configured(config, context).await.unwrap();
    let timeout = std::time::Duration::from_secs(120);
    let spec = TargetSpec::Local {
        content: content.clone(),
        gpu,
        timeout,
    };
    let target = node.resolve(spec).await.unwrap();
    let compiled = || {
        let hex = Path::new(&cache).join("hex");
        let entries = std::fs::read_dir(hex).into_iter().flatten();
        entries
            .filter(|entry| entry.as_ref().unwrap().path().extension() == Some("bin".as_ref()))
            .count()
    };

    // The child refuses the first program and compiles the second.
    for (program, artifacts) in [
        ("(def program answer", 0),
        (
            "(def program answer : [] -> (u64 val) = const.u64.0x000000000000002a)\n",
            1,
        ),
    ] {
        let sources = devnet::empty_content();
        let mut environment = paid::environment();
        for source in catena_lang::stdlib::core_sources().chain([program]) {
            let source = hellas_channel::content::upload_object(&sources.0, source.as_bytes());
            environment.sources.push(source.await.unwrap());
        }
        let root = environment.canonical_bytes().unwrap();
        hellas_channel::content::upload_object(&sources.0, &root)
            .await
            .unwrap();
        let mut plan = paid::plan();
        plan.outputs[0].kind = OutputKind::Scalar(ValueKind::U64);
        let job = Job::compute(0, evaluator.clone(), environment, plan, vec![], sources);
        let job = job.await.unwrap();
        let id = OperationId::generate().unwrap();
        let mut operation = node.submit(id, target.clone(), job.clone()).await.unwrap();
        let done = operation.result().await.unwrap();
        assert_eq!(compiled(), artifacts, "{:?}", done.output.outcome);

        let admission = invocation::Admission::exact(&job.manifest(), &[]).unwrap();
        let policy = InvocationPolicy {
            admissions: vec![admission],
            limits: invocation::Limits {
                max_upload_bytes: 1 << 20,
                max_output_bytes: 1 << 20,
                max_steps: 1,
                execution_timeout_ms: 120_000,
            },
        };
        let runner = key.public_key();
        let prepared = job.prepare(&key, [7; 32], runner, &policy).unwrap();
        let events = direct
            .execute(Admitted::new(
                prepared.clone(),
                policy.limits,
                CapacityDomain::Gpu,
                (LocalStore::Disk(content.clone()), Scope::Owner),
                WorkAdmission::payment(runner),
            ))
            .await
            .unwrap();
        let limit = hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES;
        let expected = output::verify(&prepared.request, &runner, &events, limit).unwrap();
        assert_eq!(done.output, expected);
        assert_eq!(done.provider_key, runner);
        let runs = supported && artifacts == 1;
        assert_eq!(done.output.is_success(), runs, "{:?}", done.output.outcome);
        eprintln!("{evaluator} ran a valid program: {runs}");
        if runs {
            let answer = done.output.artifacts[0].bytes.as_bytes();
            assert_eq!(answer, 42u64.to_le_bytes());
        }
    }
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn retained_channels_lists_owner_channels_across_providers_on_one_chain() {
    let directory = tempfile::tempdir().unwrap();
    let device = devnet::client_producer();
    let node = native_node(directory.path(), &device).await;
    let location = StoreLocation::for_test(directory.path());
    let chain = ChainDir::open(&location, &profile()).unwrap();
    assert!(node.retained_channels(None).await.unwrap().is_empty());
    let owner = hellas_channel::test_support::passkey(1).party_key();
    let signer = paid::client().party_key();
    let buyer = PartyKeys::new(owner, signer, CoinDelegation::Plain(signer));

    let content = paid::content_store(&chain.client()).await;
    let mut expected = Vec::new();
    let verifier = Secp256k1Verifier::new();
    for seed in [2, 3] {
        let transport = iroh::SecretKey::from_bytes(&[seed; 32]).public();
        let provider = hellas_channel::test_support::enrollment(
            &ProducerSigningKey::from_secret_bytes([seed; 32]).unwrap(),
            &paid::provider_producer(),
            *transport.as_bytes(),
            [seed; 32],
        );
        let address = ProviderAddress::of(&provider).unwrap();
        let journals = chain.client_journals(&address.to_string());
        let channel = PaidChannel::new(
            CoinId::from_bytes([seed * 10; 32]),
            paid::work_policy(),
            buyer,
        );
        let offer = PaidOffer {
            provider,
            proposal: channel.revisions[0].clone(),
            policy: paid::provider_policy(),
            addresses: vec![],
        };
        let signed = SignedPaidOffer::sign(offer, &paid::provider()).unwrap();
        hellas_sdk::client_owner::seed_fixture_duty(
            &chain,
            grant_fixture::principal(1).0,
            signer,
            &signed,
        )
        .await
        .unwrap();
        let setup = channel.revisions[0].setup_id();
        let mut store = hellas_channel::work_store::SetupStore::open(
            &journals,
            paid::network(),
            setup,
            Side::A,
            &verifier,
        )
        .await
        .unwrap();
        let origin = channel.origin();
        for record in [
            SetupRecord::Offer {
                peer: *transport.as_bytes(),
                offer: Box::new(signed),
            },
            SetupRecord::ArmedBundle {
                bundle: channel.revisions[1].encode(),
                close_descriptor: Box::new(channel.descriptor.clone()),
            },
            SetupRecord::Complete {
                edge: origin.edge,
                origin_height: origin.height,
                origin_payload: origin.payload,
            },
        ] {
            store.commit(record, &verifier).await.unwrap();
        }
        store.close().await;
        let paid = channel.descriptor.channel();
        let mut store = ChannelStore::open(
            &journals,
            paid.clone(),
            Side::A,
            origin,
            content.clone(),
            &verifier,
        )
        .await
        .unwrap();
        store.close().await.unwrap();
        expected.push((address, paid.id()));
    }
    content.finish_recovery().await.unwrap();
    content.close().await;
    let listed = async |provider| {
        let channels = node.retained_channels(provider).await?;
        let mut found: Vec<_> = channels
            .iter()
            .map(|channel| (channel.provider(), channel.channel_id()))
            .collect();
        found.sort();
        Ok::<_, Error>(found)
    };
    for held in &expected {
        assert_eq!(listed(Some(held.0)).await.unwrap(), [*held]);
    }
    expected.sort();
    assert_eq!(listed(None).await.unwrap(), expected);

    // Another chain can share this one's network name, but not its journals.
    let elsewhere = tempfile::tempdir().unwrap();
    let mut genesis = profile().genesis().clone();
    genesis.allocations[0].balance += 1;
    let identity = hellas_sdk::identity::load_existing(&directory.path().join("identity")).unwrap();
    let other = on_device(
        &identity,
        elsewhere.path(),
        &custom(&genesis, profile().trust().clone()),
    )
    .await;
    let channel = node.retained_channels(None).await.unwrap().remove(0);
    assert!(matches!(
        other.settlement(&channel).await,
        Err(Error::Identity(_))
    ));
    assert!(matches!(
        other.settle(channel).await,
        Err(Error::Identity(_))
    ));
    assert!(all_files(elsewhere.path()).is_empty());

    // Each signed offer names its provider, whatever directory holds it.
    let roots = [0, 1].map(|at| chain.client_journals(&expected[at].0.to_string()));
    let aside = chain.client().join("aside");
    let swap = || {
        for (from, to) in [
            (roots[0].as_path(), aside.as_path()),
            (roots[1].as_path(), roots[0].as_path()),
            (aside.as_path(), roots[1].as_path()),
        ] {
            std::fs::rename(from, to).unwrap();
        }
    };
    swap();
    assert!(listed(None).await.is_err());
    assert!(listed(Some(expected[0].0)).await.is_err());
    swap();
    assert_eq!(listed(None).await.unwrap(), expected);
    // An unidentified provider directory may hold funds, so the scan refuses.
    let known = expected[0].0;
    std::fs::create_dir(chain.client_journals("not-a-provider")).unwrap();
    assert!(matches!(
        listed(None).await,
        Err(Error::Paid(error)) if matches!(
            *error,
            hellas_sdk::paid_client::PaidClientError::InputMismatch("provider journal directory")
        )
    ));
    assert_eq!(listed(Some(known)).await.unwrap(), [expected[0]]);
}
