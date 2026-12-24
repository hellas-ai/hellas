//! Certified-history producer with six independent kernel databases.
//!
//! Ordering, signing, database commits and source publication are fixture-owned.
//! This does not exercise live consensus or the validator's Stateful orchestration.
//! The source serves the real light-client protocol and ChainSync; configured
//! full nodes consume that history through production verification and execution.

use hellas_private::Durability::Crash;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use commonware_codec::Encode as _;
use commonware_consensus::{
    Block as _, CertifiableBlock as _,
    simplex::types::Context,
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::Digestible as _;
use commonware_glue::stateful::db::{DatabaseSet, Merkleized as _, Unmerkleized as _};
use commonware_runtime::{Clock as _, Handle, Supervisor as _};
use hellas_kernel::{Auth, BlockHash, BlockHeight, CoinId, Context as KernelContext, PayloadHash};

use crate::HellasBlock;
use crate::app::Mempool;
use crate::config::{Genesis, GenesisEntry, GenesisValidator};
use crate::consensus::ConsensusVerifier;
use crate::domain::{
    Coin, Digest, KERNEL_FEES, Object, SettlementKey, TEST_NETWORK, Transaction, coin_object_id,
    genesis_object_id,
};
use crate::execution::store::{UtxoDatabase, utxo_db_config};
use crate::execution::test_support::{ConsensusFixture, finalization, reshape_authorized};
use crate::execution::{ChainVerifier, execute_all};
use crate::genesis::GENESIS_SCHEMA_VERSION;
use crate::indexer::fixtures::spawn_archive;
use crate::light_client::{ConsensusInfo, LightClient as _};
use crate::owner_index::{ApplyOutcome, OwnerIndex};
use crate::rpc::LocalLightClient;

/// Runs `test` on a commonware tokio runtime whose storage lives in a
/// fresh temporary directory; the devnet's databases are opened there.
pub fn run<F, Fut, T>(test: F) -> T
where
    F: FnOnce(Runtime) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    crate::execution::test_support::run_qmdb(test)
}

/// The fixture's committee size.
pub const VALIDATORS: usize = 6;

/// The runtime handed to [`Devnet::start`]; [`run`] provides one.
pub type Runtime = commonware_runtime::tokio::Context;

// ── Genesis owners ────────────────────────────────────────────────────

/// The curve a genesis owner signs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerKind {
    /// A secp256k1 owner, signing natively.
    Native,
    /// A P-256 software passkey, signing WebAuthn assertions.
    Passkey,
}

/// One genesis allocation and the fixed scalar that owns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenesisOwner {
    pub kind: OwnerKind,
    /// The owner's complete 32-byte secret scalar.
    pub secret_scalar: [u8; 32],
    pub balance: u64,
}

impl GenesisOwner {
    pub fn passkey(seed: u8) -> Self {
        let mut secret_scalar = [seed; 32];
        secret_scalar[0] = 1;
        Self {
            kind: OwnerKind::Passkey,
            secret_scalar,
            balance: 10_000,
        }
    }

    /// The settlement key genesis funds.
    pub fn key(&self) -> SettlementKey {
        match self.kind {
            OwnerKind::Native => native_signer(self.secret_scalar).party_key().into(),
            OwnerKind::Passkey => passkey(self.secret_scalar).party_key().into(),
        }
    }

    /// This owner's authorization of one kernel payload.
    pub fn authorize(&self, hash: PayloadHash) -> Auth {
        match self.kind {
            OwnerKind::Native => Auth::native(native_signer(self.secret_scalar).sign(hash)),
            OwnerKind::Passkey => Auth::webauthn(match passkey(self.secret_scalar).sign(hash) {
                Ok(assertion) => assertion,
                Err(error) => panic!("a software passkey signs: {error:?}"),
            }),
        }
    }

    /// The 32-byte secret scalar, as the CLI's file-backed signers read it.
    pub fn scalar(&self) -> [u8; 32] {
        self.secret_scalar
    }
}

fn native_signer(scalar: [u8; 32]) -> hellas_kernel::Secp256k1Signer {
    match hellas_kernel::Secp256k1Signer::from_secret_scalar(scalar) {
        Ok(signer) => signer,
        Err(error) => panic!("a fixed scalar is a secp256k1 key: {error:?}"),
    }
}

fn passkey(scalar: [u8; 32]) -> hellas_kernel::SoftPasskey {
    match hellas_kernel::SoftPasskey::from_secret_scalar(scalar) {
        Ok(passkey) => passkey,
        Err(error) => panic!("a fixed scalar is a P-256 key: {error:?}"),
    }
}

/// The genesis coin one allocation minted, named by its position in the
/// sorted allocation list — which is the index `maybe_seed_genesis`
/// writes it under.
pub fn genesis_coin(allocations: &[(SettlementKey, u64)], owner: SettlementKey) -> CoinId {
    let Some(index) = allocations.iter().position(|(key, _)| *key == owner) else {
        panic!("genesis funds this owner");
    };
    let Ok(index) = u16::try_from(index) else {
        panic!("a fixture's allocations fit in a u16");
    };
    CoinId::from_bytes(genesis_object_id(index).into())
}

/// The owner's reshape of its whole genesis coin into one coin of the same
/// value delegated to `node`, and the id of that coin.
pub fn delegate_allocation(
    allocations: &[(SettlementKey, u64)],
    owner: &GenesisOwner,
    node: SettlementKey,
) -> (Transaction, CoinId) {
    let key = owner.key();
    let (tx, ids) = reshape_authorized(
        &[coin_object_id(genesis_coin(allocations, key))],
        &[(key, Some(node), owner.balance)],
        |hash| owner.authorize(hash),
    );
    (tx, CoinId::from_bytes(ids[0].0))
}

// ── The network ───────────────────────────────────────────────────────

/// What [`Devnet::start`] builds.
pub struct DevnetConfig<'a> {
    /// Prefixes every storage partition, so devnets sharing one runtime
    /// keep separate databases.
    pub name: &'a str,
    pub owners: Vec<GenesisOwner>,
    /// How many full nodes to start; full node `i` submits through
    /// validator `i`. It syncs from every validator, as a production node
    /// reaches the committee it reads from genesis, unless the devnet was
    /// started with [`Devnet::start_with_one_sync_source`].
    pub full_nodes: usize,
}

/// One validator's own state: its database, its kernel's output, its
/// owner index, its finalized-block indexer, and its mempool.
struct Validator {
    database: crate::execution::store::UtxoReader<Runtime>,
    snapshots: tokio::sync::watch::Sender<Option<crate::execution::pipeline::Snapshot>>,
    index: OwnerIndex,
    indexer: crate::indexer::fixtures::ArchiveSource,
    mempool: Mempool,
    task: Handle<()>,
    light_client_url: String,
    chain_sync: iroh::EndpointAddr,
    sync_endpoint: iroh::Endpoint,
    #[cfg(all(test, feature = "integration-tests"))]
    sync_task: tokio::task::AbortHandle,
}

/// One runtime label per validator. Static because `Supervisor::child`
/// takes a `&'static str`.
const VALIDATOR_LABELS: [&str; VALIDATORS] = [
    "validator_0",
    "validator_1",
    "validator_2",
    "validator_3",
    "validator_4",
    "validator_5",
];

/// Six validators on one genesis, and the proposer they do not have.
pub struct Devnet {
    validators: Vec<Validator>,
    runtime_guard: Option<Runtime>,
    executor: tokio::runtime::Handle,
    document: Genesis,
    consensus_info: ConsensusInfo,
    genesis_payload: Digest,
    owners: Vec<GenesisOwner>,
    full_nodes: Vec<crate::node::FullNode>,
    rpc: tokio::task::JoinSet<()>,
    storage: Option<tempfile::TempDir>,
    sealer: Arc<Sealer>,
    /// Stops [`Devnet::keep_certifying`]'s heartbeat between seals.
    heartbeat: Option<(tokio::sync::watch::Sender<()>, tokio::task::JoinHandle<()>)>,
}

/// Everything a seal writes, as shared handles onto the validators' and
/// full nodes' state, so the heartbeat seals the same chain the test does.
struct Sealer {
    fixture: ConsensusFixture,
    allocations: Vec<(SettlementKey, u64)>,
    activity: Vec<tokio::sync::broadcast::Sender<crate::ConsensusActivity>>,
    validators: Vec<SealTarget>,
    full_nodes: Vec<crate::node::FullNode>,
    /// Held across a whole seal, so blocks are sealed one at a time. A seal
    /// owns its guard on its own task (see [`Sealer::seal`]).
    tip: Arc<tokio::sync::Mutex<Tip>>,
    /// The last sealed block, for reads that cannot wait out a seal.
    head: std::sync::Mutex<HellasBlock>,
}

/// One validator's state a seal executes against and publishes to.
struct SealTarget {
    database: crate::execution::store::UtxoReader<Runtime>,
    snapshots: tokio::sync::watch::Sender<Option<crate::execution::pipeline::Snapshot>>,
    index: OwnerIndex,
    indexer: crate::indexer::fixtures::ArchiveSource,
    mempool: Mempool,
}

struct Tip {
    writers: Vec<UtxoDatabase<Runtime>>,
    head: HellasBlock,
    height: u64,
    /// Every transaction already in finalized history, by digest.
    ///
    /// A count would not do. A mempool snapshot lists its response
    /// residents in front of its general ones, so the moment a contest
    /// answer arrives a positional cursor re-proposes transactions that
    /// are already on chain — which the kernel then refuses. This is the
    /// proposer's own rule, spelled here because there is no proposer.
    included: BTreeSet<Digest>,
}

/// Which validators a devnet full node can reach.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncSources {
    /// Every validator, as a production node reaches its committee.
    Committee,
    /// Only its own validator.
    Own,
}

// Cadence for the test chain's empty-block producer.
const HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(1);

impl Devnet {
    pub fn start(
        runtime: Runtime,
        config: DevnetConfig<'_>,
    ) -> impl std::future::Future<Output = Self> + '_ {
        Self::start_with(runtime, config, SyncSources::Committee)
    }

    /// Like [`Devnet::start`], but full node `i` knows only validator `i`'s
    /// address, so a test can take its one sync source away. Its startup
    /// then times out on the rest of the committee, as an isolated node's
    /// does.
    pub fn start_with_one_sync_source(
        runtime: Runtime,
        config: DevnetConfig<'_>,
    ) -> impl std::future::Future<Output = Self> + '_ {
        Self::start_with(runtime, config, SyncSources::Own)
    }

    fn start_with(
        runtime: Runtime,
        config: DevnetConfig<'_>,
        sources: SyncSources,
    ) -> impl std::future::Future<Output = Self> + '_ {
        // Construct the network startup future outside the caller's poll frame.
        Box::pin(async move {
            let DevnetConfig {
                name,
                owners,
                full_nodes: full_node_count,
            } = config;
            assert!(
                full_node_count <= VALIDATORS,
                "each full node has its own validator"
            );
            // Full nodes use live peer discovery; each devnet needs its own committee
            // so concurrent tests cannot accept one another's certified blocks.
            let seed = rand::random();
            let unbound =
                crate::execution::test_support::consensus_fixture_of(seed, VALIDATORS as u64);
            let document = genesis_document(&unbound, &owners);
            // The document is the network's identity, so the id everything
            // below signs under is read back out of it rather than assumed.
            let network = match crate::domain::network_id(&document) {
                Ok(network) => network,
                Err(error) => panic!("the genesis document names its network: {error}"),
            };
            assert_eq!(
                network, TEST_NETWORK,
                "every signature a test makes is bound to the id the document declares",
            );
            // Derived the way a validator derives them, sorted by key.
            let allocations = match crate::config::genesis_allocations(&document) {
                Ok(allocations) => allocations,
                Err(error) => panic!("the genesis document funds every owner: {error}"),
            };
            assert_eq!(
                allocations.len(),
                owners.len(),
                "genesis funds exactly the configured owners",
            );
            let fixture = crate::execution::test_support::consensus_fixture_in(
                seed,
                VALIDATORS as u64,
                network,
                crate::genesis_digest(&document),
            );
            let consensus_info = ConsensusInfo {
                validators: fixture
                    .leaders
                    .iter()
                    .map(|key| hex::encode(key.encode()))
                    .collect(),
                threshold_identity: fixture.assembler.identity().encode().to_vec(),
                network_id: TEST_NETWORK.as_str().to_string(),
            };

            let (root, target) = crate::execution::store::empty_state(
                runtime.child("genesis"),
                &format!("{name}-genesis"),
                1024,
                8,
            )
            .await;
            let genesis = HellasBlock::genesis(
                fixture.leaders.iter().min().unwrap().clone(),
                root,
                target,
                crate::genesis_digest(&document),
            );

            let storage = tempfile::tempdir().unwrap();
            for owner in &owners {
                std::fs::write(owner_file(storage.path(), owner), owner.scalar()).unwrap();
            }

            let mut validators = Vec::new();
            let mut writers = Vec::new();
            let mut rpc = tokio::task::JoinSet::new();
            let mut activity = Vec::new();
            for (ordinal, label) in VALIDATOR_LABELS.iter().enumerate() {
                let partition = format!("{name}_{ordinal}");
                let context = runtime.child(label);
                let config = utxo_db_config(&partition, 1024, 8);
                let database =
                    <UtxoDatabase<_> as DatabaseSet<_>>::init(context.child("db"), config, None)
                        .await;
                let (snapshots, latest) = tokio::sync::watch::channel(None);
                let reader = database.reader();
                writers.push(database);
                let database = reader;
                let (indexer, task) = spawn_archive(
                    context.child("indexer"),
                    &partition,
                    crate::config::Config {
                        mailbox_size: 32,
                        replay_buffer: 32,
                        write_buffer: 32,
                        page_cache_size: 1024,
                        page_cache_count: 8,
                        ..crate::config::Config::default()
                    },
                    fixture.verifier.clone(),
                    genesis.clone(),
                )
                .await
                .expect("a follower indexer");
                let index = OwnerIndex::new(TEST_NETWORK, &genesis, allocations.clone());
                let mempool = Mempool::default();
                let (events, _) = tokio::sync::broadcast::channel(128);
                activity.push(events.clone());

                use hellas_wire::ServiceMarker as _;
                // A validator serves chain sync under its consensus key, as
                // `validator.rs` does, so the genesis committee a full node
                // reads names endpoints it can reach. Under any other key, a
                // full node spends its startup timing out on each member.
                use commonware_cryptography::{Signer as _, ed25519};
                let key = ed25519::PrivateKey::from_seed(seed + ordinal as u64);
                assert_eq!(
                    key.public_key(),
                    fixture.leaders[ordinal],
                    "the fixture derives each member's key from the committee seed",
                );
                let key: [u8; 32] = key
                    .encode()
                    .as_ref()
                    .try_into()
                    .expect("an Ed25519 private key is 32 bytes");
                let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                    .secret_key(iroh::SecretKey::from_bytes(&key))
                    .alpns(vec![
                        hellas_rpc::services::chain_sync::ChainSync::ALPN
                            .as_bytes()
                            .to_vec(),
                        hellas_rpc::services::node::Node::ALPN.as_bytes().to_vec(),
                    ])
                    .bind()
                    .await
                    .unwrap();
                let chain_sync = endpoint.addr();
                let sync_endpoint = endpoint.clone();
                let _sync_task = rpc.spawn(crate::node::transport::serve_validator_endpoint(
                    indexer.archive.clone(),
                    events.clone(),
                    endpoint,
                    move || latest.borrow().clone(),
                    fixture.verifier.clone(),
                    context.child("chain_sync"),
                ));

                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let light_client_url = format!("ws://{}", listener.local_addr().unwrap());
                let service = crate::LightClientRpc::with_state(
                    LocalLightClient::new(
                        database.clone(),
                        index.clone(),
                        mempool.clone(),
                        indexer.archive.clone(),
                        consensus_info.clone(),
                    ),
                    events,
                    crate::LightClientRpcState::new(context.child("light_client")),
                );
                rpc.spawn(serve_light_client(listener, service));

                validators.push(Validator {
                    snapshots,
                    database,
                    index,
                    indexer,
                    mempool,
                    task,
                    light_client_url,
                    chain_sync,
                    sync_endpoint,
                    #[cfg(all(test, feature = "integration-tests"))]
                    sync_task: _sync_task,
                });
            }

            let sealer = Sealer {
                validators: validators
                    .iter()
                    .map(|validator| SealTarget {
                        snapshots: validator.snapshots.clone(),
                        database: validator.database.clone(),
                        index: validator.index.clone(),
                        indexer: validator.indexer.clone(),
                        mempool: validator.mempool.clone(),
                    })
                    .collect(),
                fixture,
                allocations,
                activity,
                full_nodes: Vec::new(),
                tip: Arc::new(tokio::sync::Mutex::new(Tip {
                    writers,
                    head: genesis.clone(),
                    height: 0,
                    included: BTreeSet::new(),
                })),
                head: std::sync::Mutex::new(genesis.clone()),
            };
            let mut devnet = Self {
                validators,
                runtime_guard: Some(runtime.child("devnet_teardown")),
                executor: tokio::runtime::Handle::current(),
                document,
                consensus_info,
                genesis_payload: genesis.digest(),
                owners,
                full_nodes: Vec::new(),
                rpc,
                storage: Some(storage),
                sealer: Arc::new(sealer),
                heartbeat: None,
            };
            for ordinal in 0..full_node_count {
                let mut config = devnet.full_node_config(
                    devnet.storage().join(format!("full-node-{ordinal}")),
                    ordinal,
                );
                if sources == SyncSources::Committee {
                    config
                        .peers
                        .extend(devnet.validators.iter().map(|v| v.chain_sync.clone()));
                }
                config
                    .peers
                    .extend(devnet.full_nodes.iter().map(|node| node.endpoint_addr()));
                let node = crate::node::FullNode::start_local(config).await.unwrap();
                devnet.full_nodes.push(node);
            }
            Arc::get_mut(&mut devnet.sealer)
                .expect("nothing shares the sealer before start returns")
                .full_nodes
                .clone_from(&devnet.full_nodes);
            devnet
        })
    }

    fn storage(&self) -> &Path {
        self.storage.as_ref().expect("live devnet storage").path()
    }

    /// The genesis document every validator started from.
    pub fn genesis(&self) -> &Genesis {
        &self.document
    }

    /// The network every signature on this chain is bound to.
    pub fn network(&self) -> hellas_kernel::NetworkId {
        TEST_NETWORK
    }

    /// The digest of the genesis block, which full nodes pin.
    pub fn genesis_payload(&self) -> Digest {
        self.genesis_payload
    }

    /// The committee and threshold identity this chain finalizes under.
    pub fn consensus_info(&self) -> &ConsensusInfo {
        &self.consensus_info
    }

    /// A verifier built from the genesis document's committee, as a
    /// client with no node provisions one.
    pub fn consensus_verifier(&self) -> ConsensusVerifier {
        match ConsensusVerifier::new(&self.consensus_info, crate::genesis_digest(&self.document)) {
            Ok(verifier) => verifier,
            Err(error) => panic!("the genesis committee verifies: {error}"),
        }
    }

    pub fn proof_verifier(&self) -> std::sync::Arc<crate::proof_verify::ProofVerifier> {
        use commonware_cryptography::{Hasher as _, Sha256};
        let genesis_json = serde_json::to_vec(&self.document).expect("fixture genesis encodes");
        let trust = crate::genesis::TrustDocument {
            schema_version: crate::genesis::TRUST_SCHEMA_VERSION,
            network_id: self.consensus_info.network_id.clone(),
            genesis_sha256: hex::encode(Sha256::hash(&[&genesis_json])),
            epochs: vec![crate::genesis::TrustEpoch {
                epoch: 0,
                start_height: 0,
                end_height: None,
                threshold_identity: hex::encode(&self.consensus_info.threshold_identity),
            }],
        };
        std::sync::Arc::new(
            crate::proof_verify::ProofVerifier::with_genesis(trust, &genesis_json)
                .expect("fixture trust verifies fixture genesis"),
        )
    }

    /// The genesis owners, as configured.
    pub fn owners(&self) -> &[GenesisOwner] {
        &self.owners
    }

    /// Genesis allocations in the order the chain minted them.
    pub fn allocations(&self) -> &[(SettlementKey, u64)] {
        &self.sealer.allocations
    }

    /// The file holding `owner`'s secret scalar: 32 raw bytes, which is a
    /// software passkey file for a [`OwnerKind::Passkey`] owner.
    pub fn owner_key_file(&self, owner: &GenesisOwner) -> PathBuf {
        assert!(
            self.owners.contains(owner),
            "a genesis owner of this devnet"
        );
        owner_file(self.storage(), owner)
    }

    /// Validator `validator`'s light-client WebSocket URL.
    pub fn light_client_url(&self, validator: usize) -> &str {
        &self.validators[validator].light_client_url
    }

    /// Every validator's light-client WebSocket URL, in committee order.
    pub fn light_client_urls(&self) -> Vec<String> {
        self.validators
            .iter()
            .map(|validator| validator.light_client_url.clone())
            .collect()
    }

    /// The light client validator `validator` serves at its URL, read in
    /// process.
    /// The consensus activity `validator` publishes; a light-client server
    /// built on [`Self::validator_light_client`] streams it to subscribers.
    pub fn validator_activity(
        &self,
        validator: usize,
    ) -> tokio::sync::broadcast::Sender<crate::ConsensusActivity> {
        self.sealer.activity[validator].clone()
    }

    pub fn validator_light_client(&self, validator: usize) -> LocalLightClient {
        let validator = &self.validators[validator];
        LocalLightClient::new(
            validator.database.clone(),
            validator.index.clone(),
            validator.mempool.clone(),
            validator.indexer.archive.clone(),
            self.consensus_info.clone(),
        )
    }

    /// A full-node configuration that submits through `validator` and
    /// syncs from it. The caller owns the node it starts.
    pub fn profile(&self, validator: usize) -> crate::genesis::ChainProfile {
        use crate::genesis::{Chain, ChainProfile, CustomChainFile};
        use commonware_cryptography::{Hasher as _, Sha256};
        let validator = &self.validators[validator];
        let genesis_json = serde_json::to_string(&self.document).unwrap();
        let mut trust = ChainProfile::known(Chain::Devnet).trust().clone();
        trust.network_id = self.document.network_id.clone();
        trust.genesis_sha256 = hex::encode(Sha256::hash(&[genesis_json.as_bytes()]));
        trust.epochs[0].threshold_identity = hex::encode(&self.consensus_info.threshold_identity);
        ChainProfile::custom(CustomChainFile {
            trust,
            validators: vec![validator.light_client_url.clone()],
            genesis_json,
        })
        .unwrap()
    }

    pub fn chain_dir(
        &self,
        home: &std::path::Path,
        validator: usize,
    ) -> crate::chain_dir::ChainDir {
        crate::chain_dir::ChainDir::open(
            &hellas_private::StoreLocation::from_home(home, Crash),
            &self.profile(validator),
        )
        .unwrap()
    }

    pub fn full_node_config(&self, home: PathBuf, validator: usize) -> crate::node::Config {
        crate::node::Config::for_profile(
            self.chain_dir(&home, validator),
            vec![self.validators[validator].chain_sync.clone()],
            None,
        )
        .unwrap()
    }

    /// The `node`th full node this devnet started.
    pub fn full_node(&self, node: usize) -> &crate::node::FullNode {
        &self.full_nodes[node]
    }

    /// The `node`th full node's view of the finalized tip.
    pub fn light_client(&self, node: usize) -> LocalLightClient {
        self.full_nodes[node]
            .view()
            .expect("the full node has executed the finalized tip")
            .client()
    }

    /// `owner`'s holdings at the finalized tip, read through full node
    /// `node`. No heartbeat seal lands during the read.
    pub async fn holdings(
        &self,
        node: usize,
        owner: SettlementKey,
    ) -> crate::light_client::Verified<crate::light_client::ObjectSnapshot> {
        let _tip = self.sealer.tip.lock().await;
        self.settled_holdings(node, owner).await
    }

    /// Holdings once full node `node` has executed the tip; a heartbeat seal
    /// that landed just before the caller took the tip may still be executing.
    async fn settled_holdings(
        &self,
        node: usize,
        owner: SettlementKey,
    ) -> crate::light_client::Verified<crate::light_client::ObjectSnapshot> {
        self.full_nodes[node]
            .wait_ready()
            .await
            .expect("the full node is running")
            .client()
            .get_holdings(owner, None)
            .await
            .expect("the owner index answers")
            .expect("the owner index has a finalized cursor")
    }

    /// The last sealed block.
    pub fn head(&self) -> HellasBlock {
        self.sealer.head.lock().unwrap().clone()
    }

    /// The height of the last sealed block.
    pub fn height(&self) -> u64 {
        commonware_consensus::Heightable::height(&self.head()).get()
    }

    /// Keeps the chain certifying while the test seals nothing, as a live
    /// chain does: whenever the head is [`HEARTBEAT`] old, seal an empty
    /// block. Transactions still land only when the test seals, and the
    /// heartbeat stops between seals at shutdown.
    pub fn keep_certifying(&mut self) {
        let sealer = self.sealer.clone();
        let context = self.context().child("heartbeat");
        let (stop, mut stopped) = tokio::sync::watch::channel(());
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stopped.changed() => return,
                    () = context.sleep(HEARTBEAT) => {},
                }
                let tip = sealer.tip.clone().lock_owned().await;
                let now = hellas_auth::authority::UnixMillis::from(context.current()).0;
                let heartbeat = u64::try_from(HEARTBEAT.as_millis()).unwrap_or(u64::MAX);
                if now >= tip.head.timestamp().saturating_add(heartbeat) {
                    Sealer::seal(&sealer, &context, tip, false, now).await;
                }
            }
        });
        self.heartbeat = Some((stop, task));
    }

    /// Stops [`Self::keep_certifying`] between seals, halting the chain
    /// until the test seals again.
    pub async fn stop_certifying(&mut self) {
        if let Some((stop, task)) = self.heartbeat.take() {
            drop(stop);
            task.await.expect("the devnet heartbeat completes");
        }
    }

    /// Plays the proposer: everything every validator's mempool has taken
    /// since the last block goes into the next one, and all six execute
    /// it.
    ///
    /// The fixture supplies ordering, certificates, commits and source publication;
    /// execution uses each source database's actual kernel. A block whose six state roots
    /// disagree is refused here rather than finalized, so nothing a test
    /// asserts can rest on one validator's private opinion of the state.
    /// Returns once every full node this devnet started has executed it.
    pub fn seal(&mut self) -> impl std::future::Future<Output = HellasBlock> + '_ {
        Box::pin(async move {
            let tip = self.sealer.tip.clone().lock_owned().await;
            let context = self.context();
            let now = hellas_auth::authority::UnixMillis::from(context.current()).0;
            Sealer::seal(&self.sealer, context, tip, true, now).await
        })
    }

    /// The devnet's runtime, which proposer clocks read; teardown takes it.
    fn context(&self) -> &Runtime {
        self.runtime_guard
            .as_ref()
            .expect("a running devnet holds its runtime")
    }

    /// Finalizes the next block using the supplied proposer clock.
    pub fn seal_at(
        &mut self,
        timestamp: u64,
    ) -> impl std::future::Future<Output = HellasBlock> + '_ {
        Box::pin(async move {
            let tip = self.sealer.tip.clone().lock_owned().await;
            Sealer::seal(&self.sealer, self.context(), tip, true, timestamp).await
        })
    }

    /// Whether any validator's mempool holds a transaction no sealed block
    /// has included yet: the event a test awaits instead of sleeping until
    /// a submission has probably arrived.
    pub async fn has_pending_transactions(&self) -> bool {
        let tip = self.sealer.tip.lock().await;
        for validator in &self.validators {
            for transaction in validator.mempool.test_transactions().await {
                let digest =
                    <commonware_cryptography::Sha256 as commonware_cryptography::Hasher>::hash(&[
                        &commonware_codec::Encode::encode(&transaction),
                    ]);
                if !tip.included.contains(&digest) {
                    return true;
                }
            }
        }
        false
    }

    /// Advances the finalized chain through a channel deadline.
    pub async fn seal_through(&mut self, height: u64) {
        while self.height() < height {
            self.seal().await;
        }
    }

    /// The coins among `candidates` that `owner` holds at the finalized
    /// tip, read from validator `node`'s executed QMDB state.
    ///
    /// QMDB has no full-object iterator, so the caller names the complete
    /// coin-id set its transaction graph can mint. Full node `node`'s
    /// owner-index projection is added to that set so an index-only extra
    /// is also caught, and the projection must then equal the coins and
    /// values actually read from QMDB.
    pub async fn coins(
        &self,
        node: usize,
        owner: SettlementKey,
        candidates: impl IntoIterator<Item = CoinId>,
    ) -> Vec<(CoinId, Coin)> {
        // The projection and the executed reads must name one block, so no
        // heartbeat seal may land between them.
        let _tip = self.sealer.tip.lock().await;
        let held = self.settled_holdings(node, owner).await;
        assert!(
            held.holdings().is_some_and(|page| page.next.is_none()),
            "a devnet owner fits one holdings page"
        );
        let projected_root = held.block.state_root;
        let mut projected = held
            .owned_coins(owner)
            .into_iter()
            .map(|(id, coin)| (id, coin.value))
            .collect::<Vec<_>>();
        projected.sort_by_key(|(id, value)| (*value, *id));

        let mut ids = candidates.into_iter().collect::<BTreeSet<_>>();
        ids.extend(projected.iter().map(|(id, _)| *id));

        let reader = self.validators[node].database.read().await.unwrap();
        assert_eq!(
            reader.root(),
            projected_root,
            "the owner projection and executed reads name the same finalized state",
        );
        let mut executed = Vec::new();
        for id in ids {
            match reader
                .get(&coin_object_id(id))
                .await
                .expect("the finalized QMDB answers a coin read")
            {
                Some(Object::Coin(coin)) if coin.owner == owner => executed.push((id, coin)),
                Some(Object::Coin(_)) | None => {}
                Some(object) => panic!(
                    "fixture coin id {id:?} resolved to a {} in finalized QMDB",
                    object.kind(),
                ),
            }
        }
        executed.sort_by_key(|(id, coin)| (coin.value, *id));
        assert_eq!(
            projected,
            executed
                .iter()
                .map(|(id, coin)| (*id, coin.value))
                .collect::<Vec<_>>(),
            "the owner-index projection agrees with the executed coin state",
        );
        executed
    }

    /// Stops every full node and server, then every follower indexer
    /// before the commonware runtime that owns it is dropped.
    pub async fn shutdown(mut self) {
        self.stop_certifying().await;
        // A seal whose caller was cancelled may still be running.
        drop(self.sealer.tip.lock().await);
        stop(
            std::mem::take(&mut self.full_nodes),
            std::mem::take(&mut self.rpc),
            std::mem::take(&mut self.validators),
        )
        .await
        .unwrap();
    }
}

impl Sealer {
    /// Seals the next block on `tip`; with `include_mempool`, everything
    /// the validators' mempools have taken since the last block goes in.
    ///
    /// The seal runs to completion on its own task, holding `tip` until it
    /// ends. Dropping the returned future does not stop it: a seal cut short
    /// inside a validator's `finalize` would drop commonware's write slot and
    /// lose that validator's database for every later read. Waits that race a
    /// seal (`try_join!`, `select!`, an unwinding test) therefore leave the
    /// chain whole, and the seal's own panics still reach the caller.
    async fn seal(
        sealer: &Arc<Self>,
        context: &Runtime,
        tip: tokio::sync::OwnedMutexGuard<Tip>,
        include_mempool: bool,
        now: u64,
    ) -> HellasBlock {
        let sealer = sealer.clone();
        let context = context.child("seal");
        let sealing = tokio::spawn(async move {
            let mut tip = tip;
            sealer
                .seal_locked(&context, &mut tip, include_mempool, now)
                .await
        });
        match sealing.await {
            Ok(block) => block,
            Err(error) => match error.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(error) => panic!("a devnet seal stopped: {error}"),
            },
        }
    }

    async fn seal_locked(
        &self,
        context: &Runtime,
        tip: &mut Tip,
        include_mempool: bool,
        now: u64,
    ) -> HellasBlock {
        let mut fresh = Vec::new();
        let mut proposed = BTreeSet::new();
        for validator in self.validators.iter().filter(|_| include_mempool) {
            for transaction in validator.mempool.test_transactions().await {
                let digest =
                    <commonware_cryptography::Sha256 as commonware_cryptography::Hasher>::hash(&[
                        &commonware_codec::Encode::encode(&transaction),
                    ]);
                if tip.included.contains(&digest) || !proposed.insert(digest) {
                    continue;
                }
                fresh.push(transaction);
            }
        }
        tip.included.extend(proposed);
        tip.height += 1;
        let timestamp = now.max(tip.head.timestamp());

        // The stamp is fixed before execution and the block is readable only
        // after it, so a block is born as old as its execution. Each
        // validator executes on its own task, so that age is one execution,
        // not six in a row.
        let parent = BlockHash::from_bytes(tip.head.digest().0);
        let height = tip.height;
        let executions: Vec<_> = self
            .validators
            .iter()
            .map(|validator| {
                let database = validator.database.clone();
                let fresh = fresh.clone();
                let allocations = self.allocations.clone();
                tokio::spawn(async move {
                    let batches = UtxoDatabase::<Runtime>::new_batches(&database)
                        .await
                        .unwrap();
                    let batches = execute_all(
                        KernelContext::with_fees(
                            TEST_NETWORK,
                            BlockHeight::new(height),
                            parent,
                            KERNEL_FEES,
                        ),
                        &ChainVerifier::new(),
                        &fresh,
                        &allocations,
                        batches,
                    )
                    .await
                    .expect("the block executes");
                    let owners = crate::execution::owner_tree::root(&batches).await.unwrap();
                    let merkleized = batches.merkleize().await.expect("state merkleizes");
                    (owners, merkleized)
                })
            })
            .collect();
        let mut root = None;
        let mut owner_root = None;
        let mut target = None;
        let mut executed = Vec::with_capacity(self.validators.len());
        for execution in executions {
            let (owners, merkleized) = execution.await.expect("a validator's execution task");
            if let Some(expected) = owner_root {
                assert_eq!(owners, expected);
            }
            owner_root = Some(owners);
            let validator_target = merkleized.target();
            if let Some(expected) = &target {
                assert_eq!(&validator_target, expected);
            }
            target = Some(validator_target);
            let validator_root = merkleized.root();
            match root {
                None => root = Some(validator_root),
                Some(agreed) => assert_eq!(
                    validator_root, agreed,
                    "every validator's own execution reaches the same state root",
                ),
            }
            executed.push(merkleized);
        }
        let Some(root) = root else {
            panic!("a devnet has at least one validator");
        };

        let block = HellasBlock::new(
            Context {
                round: Round::new(Epoch::zero(), View::new(tip.height)),
                leader: self.fixture.leaders[0].clone(),
                parent: (tip.head.context().round.view(), tip.head.digest()),
            },
            tip.head.digest(),
            Height::new(tip.height),
            timestamp,
            root,
            target.unwrap(),
            fresh,
        )
        .with_owner_root(owner_root.unwrap());
        let certificate = finalization(&self.fixture, &block).encode();
        let proof = crate::finality_proof::FinalityProof::encode(&certificate, &[]).unwrap();
        // Publish before applying on each validator. Their durable writes are independent.
        let commits = self
            .validators
            .iter()
            .zip(executed)
            .zip(std::mem::take(&mut tip.writers))
            .map(async |((validator, executed), writer)| {
                validator
                    .indexer
                    .publish_proof(block.clone(), &proof)
                    .await
                    .expect("a certified block is ingested");
                let (writer, snapshot, barrier) = writer.apply(executed).await.finalize().await;
                assert!(barrier.durable().await);
                validator.snapshots.send_replace(Some(snapshot));
                assert_eq!(
                    validator.index.apply_finalized(&block),
                    Ok(ApplyOutcome::Applied),
                );
                writer
            });
        tip.writers = futures::future::join_all(commits).await;
        tip.head = block.clone();
        *self.head.lock().unwrap() = block.clone();
        for events in &self.activity {
            let _ = events.send(crate::ConsensusActivity::Finalization {
                proposal: crate::ProposalInfo {
                    epoch: 0,
                    view: tip.height,
                    parent_view: tip.height - 1,
                    parent_payload: block.parent(),
                    payload: block.digest(),
                },
                signers: vec![],
                certificate: certificate.to_vec(),
            });
        }
        for node in &self.full_nodes {
            let mut progress = node.finalized();
            let caught_up = async {
                while progress.borrow_and_update().executed_height() < tip.height {
                    progress.changed().await.unwrap();
                }
                node.wait_ready().await.unwrap();
            };
            tokio::select! {
                () = caught_up => {}
                () = context.sleep(crate::node::RECOVERY_TIMEOUT) => panic!(
                    "full node at {:?} did not reach {} within one recovery cycle; {:?}",
                    *node.finalized().borrow(),
                    tip.height,
                    node.peer_registry()
                ),
            }
            assert_eq!(
                node.view()
                    .unwrap()
                    .client()
                    .committed_root_for_test()
                    .await,
                root
            );
        }
        block
    }
}

async fn stop(
    nodes: Vec<crate::node::FullNode>,
    mut rpc: tokio::task::JoinSet<()>,
    validators: Vec<Validator>,
) -> Result<(), crate::node::Error> {
    let mut result = Ok(());
    for node in nodes {
        if let Err(error) = node.shutdown().await {
            result = Err(error);
        }
    }
    rpc.shutdown().await;
    for validator in validators {
        validator.sync_endpoint.close().await;
        validator.task.abort();
        let _ = validator.task.await;
    }
    result
}

impl Drop for Devnet {
    fn drop(&mut self) {
        // A test that unwinds skips shutdown(); the heartbeat must not seal
        // into validators that are being stopped. It stops between seals, and
        // a seal already running (the heartbeat's, or one whose caller was
        // cancelled) finishes before anything it writes to is stopped.
        let heartbeat = self.heartbeat.take();
        let validators = std::mem::take(&mut self.validators);
        let Some(runtime) = self.runtime_guard.take() else {
            return;
        };
        let nodes = std::mem::take(&mut self.full_nodes);
        let rpc = std::mem::take(&mut self.rpc);
        let storage = self.storage.take();
        let tip = self.sealer.tip.clone();
        // Keep the runtime and its storage alive until all fixture tasks stop,
        // including when a test unwinds before calling shutdown().
        let cleanup = self.executor.spawn(async move {
            if let Some((stop, task)) = heartbeat {
                drop(stop);
                let _ = task.await;
            }
            let _sealed = tip.lock().await;
            stop(nodes, rpc, validators).await
        });
        std::thread::spawn(move || {
            let _ = futures::executor::block_on(cleanup);
            drop(runtime);
            drop(storage);
        });
    }
}

/// The genesis document this network is defined by: the six validators
/// and one allocation per owner. Nothing here bypasses the genesis key
/// parser.
fn genesis_document(fixture: &ConsensusFixture, owners: &[GenesisOwner]) -> Genesis {
    Genesis {
        schema_version: GENESIS_SCHEMA_VERSION,
        network_id: TEST_NETWORK.as_str().to_string(),
        validators: fixture
            .leaders
            .iter()
            .enumerate()
            .map(|(index, key)| GenesisValidator {
                public_key: hex::encode(key.encode()),
                label: format!("validator-{index}"),
            })
            .collect(),
        allocations: owners
            .iter()
            .map(|owner| GenesisEntry {
                address: owner.key().to_string(),
                balance: owner.balance,
            })
            .collect(),
    }
}

fn owner_file(storage: &Path, owner: &GenesisOwner) -> PathBuf {
    storage.join(format!("owner-{}.key", owner.key()))
}

/// Serves one validator's light-client protocol on `listener`, without the
/// shipped server's per-address admission limits: every client in a test
/// connects from the same loopback address.
async fn serve_light_client(
    listener: tokio::net::TcpListener,
    service: crate::LightClientRpc<LocalLightClient>,
) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.unwrap();
                let service = service.clone();
                connections.spawn(async move {
                    let ws = tokio_tungstenite::accept_async_with_config(
                        stream,
                        Some(hellas_wire::ws::websocket_config()),
                    )
                    .await
                    .unwrap();
                    let transport = hellas_wire::ws::accept_upgraded(ws, None).unwrap();
                    let _ = crate::server::serve_light_client_transport(transport, service).await;
                });
            },
            _ = connections.join_next(), if !connections.is_empty() => {},
        }
    }
}

#[cfg(all(test, feature = "integration-tests"))]
mod tests;
