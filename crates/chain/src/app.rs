pub use crate::block::HellasBlock;

#[cfg(feature = "full-node")]
use crate::domain::Transaction;
use crate::domain::{Activity, PublicKey, SettlementKey};
#[cfg(feature = "full-node")]
use crate::domain::{KERNEL_FEES, MAX_BLOCK_TX_BYTES, MAX_TXS_PER_BLOCK};
#[cfg(feature = "full-node")]
use crate::execution::store::UtxoDatabase;
use crate::execution::store::empty_state;
#[cfg(feature = "indexer-api")]
use crate::execution::store::public_changes;
#[cfg(feature = "full-node")]
use crate::execution::{ChainVerifier, execute_proposal};
use crate::light_client::{ConsensusActivity, ProposalInfo};
use crate::owner_index::OwnerIndex;
use commonware_actor::Feedback;
use commonware_codec::Encode;
#[cfg(feature = "full-node")]
use commonware_codec::EncodeSize;
#[cfg(feature = "full-node")]
use commonware_consensus::simplex::{marshal::ancestry::Ancestry, types::Context};
#[cfg(feature = "full-node")]
use commonware_consensus::{CertifiableBlock, Heightable, types::Height};
use commonware_consensus::{
    Reporter,
    simplex::types::{Activity as SimplexActivity, Proposal},
};
#[cfg(feature = "full-node")]
use commonware_cryptography::Digestible;
#[cfg(feature = "full-node")]
use commonware_cryptography::Hasher;
use commonware_cryptography::sha256::Digest;
#[cfg(feature = "full-node")]
use commonware_cryptography::sha256::Sha256;
#[cfg(feature = "full-node")]
use commonware_glue::stateful::{
    Application as StatefulApplication, ExecutionError as StatefulError, Finality, Input, Proposed,
    db::{DatabaseSet, Merkleized as _, Unmerkleized as _},
};
use commonware_runtime::Spawner;
#[cfg(feature = "full-node")]
use commonware_runtime::telemetry::metrics::raw::Gauge;
use commonware_storage::Context as StorageContext;
#[cfg(feature = "full-node")]
use commonware_utils::SystemTimeExt;
#[cfg(feature = "full-node")]
use futures::StreamExt;
use hellas_kernel::NetworkId;
#[cfg(feature = "validator")]
use hellas_rpc::SubmitTxOutcome;
#[cfg(feature = "full-node")]
use rand::Rng;
#[cfg(feature = "full-node")]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[cfg(feature = "full-node")]
use std::sync::Arc;
#[cfg(feature = "full-node")]
use tokio::sync::Mutex;
use tokio::sync::broadcast;
#[cfg(feature = "full-node")]
use tracing::{error, info, warn};

type MarshalVariant = commonware_consensus::simplex::marshal::standard::Standard<HellasBlock>;
pub type MarshalMailbox<S = crate::consensus::Verifier> =
    commonware_consensus::simplex::marshal::core::Mailbox<S, MarshalVariant, PublicKey>;

#[derive(Clone, Copy)]
pub struct ApplicationConfig {
    pub page_cache_size: u16,
    pub page_cache_count: usize,
}

impl Default for ApplicationConfig {
    fn default() -> Self {
        Self {
            page_cache_size: crate::execution::store::DEFAULT_PAGE_CACHE_SIZE.get(),
            page_cache_count: crate::execution::store::DEFAULT_PAGE_CACHE_COUNT.get(),
        }
    }
}

#[cfg(feature = "full-node")]
#[cfg(feature = "validator")]
pub const GENERAL_MEMPOOL_CAPACITY: usize = 120;
/// Finalized-state reconciliations that may retain a general-lane entry
/// before it is evicted as an orphan.
///
/// `submit_general` admits without semantic validation and a missing input
/// is classified as transient, so a never-includable transaction would
/// otherwise hold capacity forever. Reconciliation re-executes a window of
/// `RECONCILED_PER_BLOCK` residents and advances it one slot per finalized
/// block, so each resident is examined on `RECONCILED_PER_BLOCK` consecutive
/// blocks per rotation of a full pool. A resident that fails every
/// examination reaches this bound within one rotation plus
/// `GENERAL_MEMPOOL_MAX_STRIKES` blocks (about `GENERAL_MEMPOOL_CAPACITY +
/// 2 * CHANNEL_MEMPOOL_CAPACITY + GENERAL_MEMPOOL_MAX_STRIKES`). Admission may
/// evict a resident earlier once reconciliation has retained it at least
/// once, but never one that has not been examined.
#[cfg(feature = "full-node")]
pub const GENERAL_MEMPOOL_MAX_STRIKES: u32 = 8;
/// Independent capacity for turn answers and for other channel moves.
#[cfg(feature = "full-node")]
#[cfg(feature = "validator")]
pub const CHANNEL_MEMPOOL_CAPACITY: usize = 64;
/// Mempool residents re-executed against committed state per finalized block.
///
/// Post-finalization reconciliation runs inside `finalized`, which consensus
/// awaits, so its cost is paid by every validator on every block. Bounding it
/// keeps that cost independent of how full the pool is; the offset rotates
/// with height, so a pool of `GENERAL_MEMPOOL_CAPACITY +
/// 2 * CHANNEL_MEMPOOL_CAPACITY` is still fully covered within a handful of
/// blocks. Pruning is an optimisation and nothing depends on it happening in
/// the same block that invalidated a transaction: `propose` re-checks every
/// candidate it picks up.
#[cfg(feature = "full-node")]
pub const RECONCILED_PER_BLOCK: usize = 32;

#[cfg(feature = "full-node")]
#[derive(Clone)]
pub(crate) struct MempoolEntry {
    pub(crate) digest: Digest,
    pub(crate) transaction: Transaction,
    /// Reconciliations that retained this entry. Local scheduling state,
    /// not part of the transaction, so it is never encoded.
    pub(crate) strikes: u32,
}

#[cfg(feature = "full-node")]
impl MempoolEntry {
    #[cfg(feature = "validator")]
    pub(crate) fn new(transaction: Transaction) -> Self {
        let digest = Sha256::hash(&[&transaction.encode()]);
        Self {
            digest,
            transaction,
            strikes: 0,
        }
    }
}

#[cfg(feature = "full-node")]
#[derive(Default)]
pub(crate) struct MempoolState {
    pub(crate) general: VecDeque<MempoolEntry>,
    pub(crate) channel_moves: BTreeMap<crate::domain::ChannelSlot, MempoolEntry>,
}

#[cfg(feature = "full-node")]
impl MempoolState {
    /// Insert a general-lane entry, displacing the oldest resident that
    /// reconciliation has already retained if the lane is full.
    ///
    /// A zero-strike resident has never been examined, so it is never
    /// displaced: the newcomer is told the lane is full instead.
    #[cfg(feature = "validator")]
    pub(crate) fn admit_general(&mut self, entry: MempoolEntry) -> SubmitTxOutcome {
        if self
            .general
            .iter()
            .any(|resident| resident.digest == entry.digest)
        {
            return SubmitTxOutcome::Duplicate;
        }
        if self.general.len() >= GENERAL_MEMPOOL_CAPACITY {
            let Some(index) = self
                .general
                .iter()
                .position(|resident| resident.strikes > 0)
            else {
                return SubmitTxOutcome::Full;
            };
            self.general.remove(index);
        }
        self.general.push_back(entry);
        SubmitTxOutcome::Enqueued
    }
}

#[cfg(feature = "full-node")]
#[derive(Clone, Default)]
pub struct Mempool {
    pub(crate) inner: Arc<Mutex<MempoolState>>,
}

#[cfg(feature = "full-node")]
impl Mempool {
    #[cfg(all(test, feature = "validator"))]
    pub(crate) async fn test_submit(&self, tx: Transaction) -> SubmitTxOutcome {
        self.inner.lock().await.admit_general(MempoolEntry::new(tx))
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "validator"))]
    pub(crate) async fn test_transactions(&self) -> Vec<Transaction> {
        let mempool = self.inner.lock().await;
        mempool
            .channel_moves
            .values()
            .chain(mempool.general.iter())
            .map(|entry| entry.transaction.clone())
            .collect()
    }

    async fn snapshot(&self) -> Vec<MempoolEntry> {
        let mempool = self.inner.lock().await;
        mempool
            .channel_moves
            .values()
            .chain(mempool.general.iter())
            .cloned()
            .collect()
    }

    /// Count one finalized-state reconciliation that retained each resident.
    ///
    /// Only the general lane is strike-tracked: the response lane has its
    /// own slot sweep and replacement rules, and striking it would change
    /// that lane's lifetime.
    async fn strike(&self, digests: &BTreeSet<Digest>) {
        let mut mempool = self.inner.lock().await;
        for entry in &mut mempool.general {
            if digests.contains(&entry.digest) {
                entry.strikes = entry.strikes.saturating_add(1);
            }
        }
    }

    /// A candidate that executed against committed state is not an orphan;
    /// forget any strikes it accrued while its inputs were missing.
    async fn clear_strikes(&self, digests: &BTreeSet<Digest>) {
        let mut mempool = self.inner.lock().await;
        for entry in &mut mempool.general {
            if digests.contains(&entry.digest) {
                entry.strikes = 0;
            }
        }
    }

    /// Drop general-lane residents that failed reconciliation
    /// [`GENERAL_MEMPOOL_MAX_STRIKES`] times.
    async fn evict_orphans(&self) {
        let mut mempool = self.inner.lock().await;
        mempool
            .general
            .retain(|entry| entry.strikes < GENERAL_MEMPOOL_MAX_STRIKES);
    }

    async fn remove(&self, digests: &BTreeSet<Digest>) {
        let mut mempool = self.inner.lock().await;
        // Exact-digest removal cannot replace a newer response or reinsert an
        // entry removed while validation was in flight.
        mempool
            .general
            .retain(|entry| !digests.contains(&entry.digest));
        mempool
            .channel_moves
            .retain(|_, entry| !digests.contains(&entry.digest));
    }
}

pub type Application = ApplicationFor<crate::consensus::Verifier>;

#[derive(Clone)]
pub struct ApplicationFor<S: commonware_cryptography::certificate::Verifier> {
    #[cfg(not(feature = "full-node"))]
    marker: std::marker::PhantomData<S>,
    #[cfg(feature = "full-node")]
    network: NetworkId,
    genesis: HellasBlock,
    /// Allocations used when proposing or executing the first block.
    #[cfg(feature = "full-node")]
    genesis_allocations: Arc<Vec<(SettlementKey, u64)>>,
    owner_index: OwnerIndex,
    #[cfg(feature = "full-node")]
    verifier: Arc<ChainVerifier>,
    #[cfg(feature = "full-node")]
    pub(crate) mempool: Option<Mempool>,
    #[cfg(feature = "full-node")]
    pub(crate) publication: Option<crate::execution::pipeline::Publication<S>>,
}

impl<S: commonware_cryptography::certificate::Verifier> ApplicationFor<S> {
    #[cfg(feature = "full-node")]
    #[cfg(feature = "validator")]
    pub(crate) fn mempool(&mut self) -> Mempool {
        self.mempool.get_or_insert_with(Mempool::default).clone()
    }

    pub fn genesis_block(&self) -> HellasBlock {
        self.genesis.clone()
    }

    pub fn owner_index(&self) -> OwnerIndex {
        self.owner_index.clone()
    }

    pub async fn new<E>(
        context: E,
        network: NetworkId,
        genesis_digest: Digest,
        genesis_leader: PublicKey,
        genesis_allocations: Vec<(SettlementKey, u64)>,
        partition_prefix: &str,
        config: ApplicationConfig,
    ) -> Self
    where
        E: StorageContext + Spawner,
    {
        #[cfg(feature = "full-node")]
        let executed_height = context.register(
            "executed_height",
            "Height of the locally committed execution checkpoint",
            Gauge::default(),
        );
        let (state_root, sync_target) = empty_state(
            context,
            partition_prefix,
            config.page_cache_size,
            config.page_cache_count,
        )
        .await;
        let genesis = HellasBlock::genesis(genesis_leader, state_root, sync_target, genesis_digest);
        let owner_index = OwnerIndex::new(network, &genesis, genesis_allocations.clone());
        #[cfg(feature = "full-node")]
        let owner_index = owner_index.with_executed_height(executed_height);
        Self {
            #[cfg(not(feature = "full-node"))]
            marker: std::marker::PhantomData,
            #[cfg(feature = "full-node")]
            network,
            genesis,
            #[cfg(feature = "full-node")]
            genesis_allocations: Arc::new(genesis_allocations),
            owner_index,
            #[cfg(feature = "full-node")]
            verifier: Arc::new(ChainVerifier::new()),
            #[cfg(feature = "full-node")]
            mempool: None,
            #[cfg(feature = "full-node")]
            publication: None,
        }
    }
}

#[cfg(feature = "full-node")]
fn kernel_context(
    network: NetworkId,
    height: Height,
    previous_hash: Digest,
) -> hellas_kernel::Context {
    hellas_kernel::Context::with_fees(
        network,
        hellas_kernel::BlockHeight::new(height.get()),
        hellas_kernel::BlockHash::from_bytes(previous_hash.0),
        KERNEL_FEES,
    )
}

// Each method boxes its future at the boundary into commonware's generic
// actor: the actor's poll frames grow with these futures, and debug builds
// copy them per await.
#[cfg(feature = "full-node")]
impl<E, S: crate::indexer::ChainVerifier> StatefulApplication<E> for ApplicationFor<S>
where
    E: Rng + Spawner + StorageContext + Send + Sync + 'static,
{
    type Verifier = S;
    type Context = Context<Digest, PublicKey>;
    type Block = HellasBlock;
    type Databases = UtxoDatabase<E>;
    type Provider = ();
    type Input = ();
    type Captured = ();

    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<E>>::SyncTargets {
        block.sync_target()
    }

    async fn genesis(&mut self) -> Self::Block {
        self.genesis.clone()
    }

    async fn propose(
        &mut self,
        context: (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        _input: Input<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, E>>, StatefulError> {
        Box::pin(async move {
            let (runtime, consensus_context) = context;
            let Some(parent) = ancestry.next().await else {
                return Ok(None);
            };
            let Some(pool) = &self.mempool else {
                return Ok(None);
            };
            let snapshot = pool.snapshot().await;
            // A proposed block is not a commitment. Keep resident transactions
            // until finality, but do not execute them twice in one ancestry.
            let finalized_height = self.owner_index.cursor().height;
            let resident_digests: BTreeSet<_> = snapshot.iter().map(|entry| entry.digest).collect();
            let mut ancestor_transactions = BTreeSet::new();
            let mut ancestor = Some(parent.clone());
            if !snapshot.is_empty() {
                while let Some(digested) = ancestor {
                    let block = digested.inner();
                    if block.height().get() <= finalized_height {
                        break;
                    }
                    ancestor_transactions.extend(
                        block
                            .txs()
                            .iter()
                            .map(|tx| Sha256::hash(&[&tx.encode()]))
                            .filter(|digest| resident_digests.contains(digest)),
                    );
                    if ancestor_transactions.len() == resident_digests.len() {
                        break;
                    }
                    ancestor = ancestry.next().await;
                }
            }
            let pending: Vec<_> = snapshot
                .into_iter()
                .filter(|entry| !ancestor_transactions.contains(&entry.digest))
                .collect();
            // The snapshot lists turn answers first. Charge their actual encoded
            // sizes: a response with a certificate and a concession have different widths.
            let mut candidates = Vec::new();
            let mut bytes = 0_usize;
            for entry in pending {
                let next = bytes.saturating_add(entry.transaction.encode_size());
                if candidates.len() == MAX_TXS_PER_BLOCK || next > MAX_BLOCK_TX_BYTES {
                    break;
                }
                bytes = next;
                candidates.push(entry.transaction);
            }
            let block_height = Height::new(parent.height().get() + 1);
            let block_parent = parent.digest();
            let timestamp = runtime
                .current()
                .epoch_millis()
                .max(parent.inner().timestamp());
            let (batches, txs, _retained) = execute_proposal(
                kernel_context(self.network, block_height, block_parent),
                self.verifier.as_ref(),
                candidates,
                &self.genesis_allocations,
                MAX_TXS_PER_BLOCK,
                MAX_BLOCK_TX_BYTES,
                batches,
            )
            .await?;
            let owner_root = crate::execution::owner_tree::root(&batches)
                .await
                .map_err(crate::execution::ExecutionError::from)?;
            let merkleized = batches.merkleize().await?;

            let block = HellasBlock::new(
                consensus_context,
                block_parent,
                block_height,
                timestamp,
                merkleized.root(),
                merkleized.target(),
                txs,
            )
            .with_owner_root(owner_root);
            Ok(Some(Proposed { block, merkleized }))
        })
        .await
    }

    async fn process(
        &mut self,
        (_, consensus_context): (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        finality: Finality,
    ) -> Result<Option<<Self::Databases as DatabaseSet<E>>::Merkleized>, StatefulError> {
        let Some(block) = ancestry.next().await else {
            return Ok(None);
        };
        if finality == Finality::Candidate {
            let Some(parent) = ancestry.next().await else {
                return Ok(None);
            };
            if let Err(err) = block.inner().validate(
                &consensus_context,
                parent.height().next(),
                parent.digest(),
                parent.inner().timestamp(),
            ) {
                warn!(%err, payload = ?block.digest(), "block validation failed");
                return Ok(None);
            }
        }
        let executed = crate::execution::finalized::execute(
            block.inner(),
            self.network,
            &self.genesis_allocations,
            self.verifier.as_ref(),
            batches,
        )
        .await?;
        Ok(Some(executed))
    }

    async fn capture(
        &mut self,
        _context: (E, Self::Context),
        _block: &Self::Block,
        _batches: &<Self::Databases as DatabaseSet<E>>::Merkleized,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
        #[cfg(feature = "indexer-api")]
        if let Some(publication) = &self.publication
            && let Some(index) = &publication.index
            && let Err(error) = index
                .prepare(_block, public_changes(&_batches.operations().1))
                .await
        {
            publication.fail(_block, "index intent", error).await;
        }
    }

    async fn finalized(
        &mut self,
        _context: (E, Self::Context),
        block: &Self::Block,
        (): Self::Captured,
        databases: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
        Box::pin(async move {
            {
                let reader = databases.read().await.expect("execution database open");
                assert_eq!(reader.root(), block.state_root());
                assert_eq!(
                    crate::execution::owner_tree::stored_root(&*reader)
                        .await
                        .expect("applied owner root"),
                    block.owner_root(),
                    "certified owner root differs from applied state"
                );
            }
            // Readers woken by publication must see this block's owner cursor.
            self.owner_index.publish_cursor(block);
            if let Some(publication) = &self.publication {
                publication.finalized(block).await;
            }
            let Some(mempool) = &self.mempool else {
                return;
            };
            mempool
                .remove(
                    &block
                        .txs()
                        .iter()
                        .map(|tx| Sha256::hash(&[&tx.encode()]))
                        .collect(),
                )
                .await;
            // Reconcile against committed state, never a speculative proposal.
            // Each candidate gets its own disposable batch so one candidate's
            // effects cannot invalidate another.
            {
                let mut rejected = BTreeSet::new();
                let candidates = mempool.snapshot().await;
                // Admission caps how many transactions the pool holds, not how
                // often each is re-examined. Reconciling the whole pool here
                // would make every validator pay one full kernel execution per
                // resident per block, and `submit_general` admits without
                // semantic validation while `ObjectNotFound` is transient and so
                // retained -- a peer can park `GENERAL_MEMPOOL_CAPACITY`
                // never-includable transactions and have them re-verified
                // forever. Examine a bounded window instead, starting at an
                // offset derived from the height so the whole pool is still
                // covered, just across several blocks rather than all at once.
                // A retained resident accrues a strike so repeated failures
                // bound its lifetime instead of letting it hold capacity
                // forever.
                let examined = candidates.len().min(RECONCILED_PER_BLOCK);
                let start = if candidates.is_empty() {
                    0
                } else {
                    usize::try_from(block.height().get() % candidates.len() as u64).unwrap_or(0)
                };
                let mut executable = BTreeSet::new();
                let mut transient = BTreeSet::new();
                for offset in 0..examined {
                    let candidate = &candidates[(start + offset) % candidates.len()];
                    let outcome = execute_proposal(
                        kernel_context(
                            self.network,
                            Height::new(block.height().get() + 1),
                            block.digest(),
                        ),
                        self.verifier.as_ref(),
                        vec![candidate.transaction.clone()],
                        &self.genesis_allocations,
                        MAX_TXS_PER_BLOCK,
                        MAX_BLOCK_TX_BYTES,
                        Self::Databases::new_batches(&databases)
                            .await
                            .expect("execution database open"),
                    )
                    .await;
                    // `propose` treats this same error set as a skipped round
                    // (see `proposal execution failed` above). Pruning is an
                    // optimisation -- a transaction left in the pool is retried
                    // next block -- so a storage fault must not be more fatal
                    // here than it is there.
                    let (_, included, retained) = match outcome {
                        Ok(outcome) => outcome,
                        Err(err) => {
                            error!(?err, "finalized mempool validation failed");
                            break;
                        }
                    };
                    if !retained.is_empty() {
                        transient.insert(candidate.digest);
                    } else if !included.is_empty() {
                        executable.insert(candidate.digest);
                    } else {
                        rejected.insert(candidate.digest);
                    }
                }
                mempool.clear_strikes(&executable).await;
                mempool.strike(&transient).await;
                mempool.evict_orphans().await;
                mempool.remove(&rejected).await;
            }
            info!(
                name: "app.finalized",
                height = %block.height(),
                view = %block.context().round.view(),
                payload = ?block.digest(),
                tx_count = block.txs().len(),
            );
        })
        .await
    }
}

#[derive(Clone)]
pub struct ActivityReporter<R> {
    inner: R,
    activity_tx: broadcast::Sender<ConsensusActivity>,
}

impl<R> ActivityReporter<R> {
    pub fn new(inner: R, activity_tx: broadcast::Sender<ConsensusActivity>) -> Self {
        Self { inner, activity_tx }
    }
}

impl<R> Reporter for ActivityReporter<R>
where
    R: Reporter<Activity = Activity> + Send,
{
    type Activity = Activity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Some(converted) = convert_activity(&activity) {
            let _ = self.activity_tx.send(converted);
        }
        self.inner.report(activity)
    }
}

fn proposal_info(p: &Proposal<Digest>) -> ProposalInfo {
    ProposalInfo {
        epoch: p.round.epoch().get(),
        view: p.round.view().get(),
        parent_view: p.parent.get(),
        parent_payload: Digest::from([0u8; 32]),
        payload: p.payload,
    }
}

fn certificate_signers() -> Vec<u32> {
    // The recovered BLS threshold certificate is deliberately
    // non-attributable: it proves a quorum signed, but does not retain a
    // signer bitmap. Consumers that need identities must subscribe to the
    // individual Notarize/Nullify activity emitted alongside certificates.
    Vec::new()
}

fn convert_activity(activity: &Activity) -> Option<ConsensusActivity> {
    match activity {
        SimplexActivity::Notarize(n) => Some(ConsensusActivity::Notarize {
            proposal: proposal_info(&n.proposal),
            signer: n.attestation.signer.get(),
            signature: n.attestation.signature.encode().to_vec(),
        }),
        SimplexActivity::Notarization(n) | SimplexActivity::Certification(n) => {
            Some(ConsensusActivity::Notarization {
                proposal: proposal_info(&n.proposal),
                signers: certificate_signers(),
                certificate: n.certificate.encode().to_vec(),
            })
        }
        SimplexActivity::Nullify(n) => Some(ConsensusActivity::Nullify {
            epoch: n.round.epoch().get(),
            view: n.round.view().get(),
            signer: n.attestation.signer.get(),
            signature: n.attestation.signature.encode().to_vec(),
        }),
        SimplexActivity::Nullification(n) => Some(ConsensusActivity::Nullification {
            epoch: n.round.epoch().get(),
            view: n.round.view().get(),
            signers: certificate_signers(),
            certificate: n.certificate.encode().to_vec(),
        }),
        SimplexActivity::Finalization(f) => Some(ConsensusActivity::Finalization {
            proposal: proposal_info(&f.proposal),
            signers: certificate_signers(),
            certificate: f.certificate.encode().to_vec(),
        }),
        SimplexActivity::ConflictingNotarize(_) => None,
        SimplexActivity::Finalize(_)
        | SimplexActivity::ConflictingFinalize(_)
        | SimplexActivity::NullifyFinalize(_) => None,
    }
}

#[cfg(all(test, feature = "validator"))]
mod tests {
    use super::*;
    use crate::execution::{
        store::{UtxoDatabase, utxo_db_config},
        test_support::{
            commit, fresh_batch, kernel_fixture, kernel_fixture_at, run_qmdb, validator_key,
        },
    };
    use commonware_consensus::simplex::marshal::ancestry::from_iter;
    use commonware_consensus::types::{Epoch, Round, View};
    use commonware_cryptography::Digested;
    use commonware_cryptography::Signer as _;
    use commonware_runtime::{Supervisor as _, tokio};

    impl Application {
        fn with_pool(&self, pool: &Mempool) -> Self {
            Self {
                mempool: Some(pool.clone()),
                ..self.clone()
            }
        }
    }

    fn ancestry<const N: usize>(blocks: [&HellasBlock; N]) -> impl Ancestry<HellasBlock> + use<N> {
        from_iter(blocks.map(|block| Digested::precomputed(block.clone(), block.digest())))
    }

    fn next_consensus_context(parent: &HellasBlock) -> Context<Digest, PublicKey> {
        let height = parent.height().get() + 1;
        Context {
            round: Round::new(Epoch::zero(), View::new(height)),
            leader: validator_key(0).public_key(),
            parent: (parent.context().round.view(), parent.digest()),
        }
    }

    async fn propose_from(
        app: &mut Application,
        runtime: &tokio::Context,
        database: &UtxoDatabase<tokio::Context>,
        parent: &HellasBlock,
        candidates: Vec<Transaction>,
        label: &'static str,
    ) -> (Proposed<Application, tokio::Context>, Vec<Transaction>) {
        if parent.height().get() > app.owner_index.cursor().height {
            app.owner_index
                .apply_finalized(parent)
                .expect("finalized test parent");
        }
        let mempool = Mempool::default();
        for tx in candidates {
            mempool.test_submit(tx).await;
        }
        let proposed = app
            .with_pool(&mempool)
            .propose(
                (runtime.child(label), next_consensus_context(parent)),
                ancestry([parent]),
                fresh_batch(database).await,
                Input {
                    upstream: (),
                    provider: (),
                },
            )
            .await
            .unwrap()
            .expect("application proposal");
        (proposed, mempool.test_transactions().await)
    }

    async fn verifies_from(
        app: &mut Application,
        runtime: &tokio::Context,
        database: &UtxoDatabase<tokio::Context>,
        parent: &HellasBlock,
        block: &HellasBlock,
        label: &'static str,
    ) -> bool {
        app.process(
            (runtime.child(label), block.context()),
            ancestry([block, parent]),
            fresh_batch(database).await,
            Finality::Candidate,
        )
        .await
        .is_ok_and(|result| result.is_some())
    }

    fn candidate_block(parent: &HellasBlock, tx: Transaction) -> HellasBlock {
        HellasBlock::new(
            next_consensus_context(parent),
            parent.digest(),
            Height::new(parent.height().get() + 1),
            parent.timestamp(),
            parent.state_root(),
            parent.sync_target(),
            vec![tx],
        )
    }

    #[test]
    fn kernel_context_binds_block_height_parent_hash_and_consensus_fees() {
        let parent = Digest::from([0x42; 32]);
        let context = kernel_context(crate::domain::TEST_NETWORK, Height::new(17), parent);
        assert_eq!(context.block_height(), hellas_kernel::BlockHeight::new(17));
        assert_eq!(
            context.previous_hash(),
            hellas_kernel::BlockHash::from_bytes(parent.0)
        );
        assert_eq!(context.fees(), KERNEL_FEES);
    }

    #[test]
    fn finalized_notification_observes_the_published_owner_cursor() {
        use commonware_runtime::Metrics as _;
        use std::{
            future::Future as _,
            sync::Mutex,
            task::{Context as TaskContext, Wake, Waker},
        };

        struct ObserveCursor {
            owner: OwnerIndex,
            observed: Mutex<Option<crate::owner_index::OwnerCursor>>,
        }
        impl Wake for ObserveCursor {
            fn wake(self: Arc<Self>) {
                *self.observed.lock().unwrap() = Some(self.owner.cursor());
            }
        }

        run_qmdb(|runtime| async move {
            let fixture = kernel_fixture(100).unwrap();
            let mut app = Application::new(
                runtime.child("app"),
                crate::domain::TEST_NETWORK,
                commonware_cryptography::sha256::Digest::from([0; 32]),
                validator_key(0).public_key(),
                fixture.allocations,
                "publication_app",
                ApplicationConfig::default(),
            )
            .await;
            let mut database = <UtxoDatabase<_> as DatabaseSet<_>>::init(
                runtime.child("database"),
                utxo_db_config("publication_db", 1024, 8),
                None,
            )
            .await;
            let genesis = app.genesis_block();
            let (archive, task) = crate::indexer::fixtures::spawn_archive(
                runtime.child("archive"),
                "publication_archive",
                crate::config::Config::default(),
                crate::execution::test_support::consensus_fixture(97521).verifier,
                genesis.clone(),
            )
            .await
            .unwrap();
            let readiness = Arc::new(crate::node::Readiness::default());
            let mut receiver = readiness.state.subscribe();
            app.publication = Some(crate::execution::pipeline::Publication {
                archive: archive.archive,
                retention: None,
                readiness,
                #[cfg(feature = "indexer-api")]
                index: None,
            });
            let (Proposed { block, merkleized }, _) =
                propose_from(&mut app, &runtime, &database, &genesis, vec![], "proposal").await;
            database = commit(database, merkleized).await;

            // Inspect the cursor synchronously when publication wakes a reader;
            // checking after finalized() returns would miss the race.
            let observer = Arc::new(ObserveCursor {
                owner: app.owner_index(),
                observed: Mutex::new(None),
            });
            let waker = Waker::from(observer.clone());
            let mut changed = std::pin::pin!(receiver.changed());
            assert!(
                changed
                    .as_mut()
                    .poll(&mut TaskContext::from_waker(&waker))
                    .is_pending()
            );
            app.finalized(
                (runtime.child("finalized"), block.context()),
                &block,
                (),
                database.reader(),
            )
            .await;
            assert!(runtime.encode().contains("app_executed_height 1"));
            task.abort();
            let _ = task.await;
            assert_eq!(
                *observer.observed.lock().unwrap(),
                Some(crate::owner_index::OwnerCursor {
                    height: block.height().get(),
                    payload: block.digest(),
                    state_root: block.state_root(),
                }),
            );
        });
    }

    #[test]
    fn abandoned_proposal_keeps_accepted_transaction_for_retry() {
        run_qmdb(|runtime| async move {
            let fixture = kernel_fixture(100).expect("kernel fixture");
            let mut app = Application::new(
                runtime.child("app"),
                crate::domain::TEST_NETWORK,
                commonware_cryptography::sha256::Digest::from([0; 32]),
                validator_key(0).public_key(),
                fixture.allocations.clone(),
                "abandoned_proposal_app",
                ApplicationConfig {
                    page_cache_size: 1024,
                    page_cache_count: 8,
                },
            )
            .await;
            let database_context = runtime.child("database");
            let config = utxo_db_config("abandoned_proposal_db", 1024, 8);
            let mut database =
                <UtxoDatabase<_> as DatabaseSet<_>>::init(database_context, config, None).await;
            let genesis = app.genesis_block();
            let mempool = app.mempool();
            let transaction = Transaction::Kernel(fixture.open.clone());
            let bad_auth = Transaction::Kernel(fixture.bad_auth_open().expect("invalid signature"));
            // An empty finalized block from another proposer must prune bad
            // signatures without consuming this node's valid pending Open.
            let empty_pool = Mempool::default();
            let empty = app
                .with_pool(&empty_pool)
                .propose(
                    (runtime.child("empty"), next_consensus_context(&genesis)),
                    ancestry([&genesis]),
                    fresh_batch(&database).await,
                    Input {
                        upstream: (),
                        provider: (),
                    },
                )
                .await
                .unwrap()
                .expect("empty block");
            mempool.test_submit(transaction.clone()).await;
            mempool.test_submit(bad_auth).await;
            let Proposed {
                block: parent,
                merkleized,
            } = empty;
            database = commit(database, merkleized).await;
            app.finalized(
                (runtime.child("empty_finalized"), parent.context()),
                &parent,
                (),
                database.reader(),
            )
            .await;
            assert_eq!(mempool.test_transactions().await.len(), 1);
            let genesis = parent;
            assert_eq!(
                mempool.test_submit(transaction.clone()).await,
                SubmitTxOutcome::Duplicate
            );
            for label in ["abandoned", "retry"] {
                let proposed = app
                    .with_pool(&mempool)
                    .propose(
                        (runtime.child(label), next_consensus_context(&genesis)),
                        ancestry([&genesis]),
                        fresh_batch(&database).await,
                        Input {
                            upstream: (),
                            provider: (),
                        },
                    )
                    .await
                    .unwrap()
                    .expect("proposal");
                assert_eq!(proposed.block.txs().len(), 1);
                assert_eq!(proposed.block.txs()[0].encode(), transaction.encode());
                // Consensus may abandon this completed proposal after its view
                // times out. Neither the block nor its batches are finalized.
                drop(proposed);
            }
            let proposed = app
                .with_pool(&mempool)
                .propose(
                    (
                        runtime.child("to_finalize"),
                        next_consensus_context(&genesis),
                    ),
                    ancestry([&genesis]),
                    fresh_batch(&database).await,
                    Input {
                        upstream: (),
                        provider: (),
                    },
                )
                .await
                .unwrap()
                .expect("proposal to finalize");
            let Proposed { block, merkleized } = proposed;
            // Supply this parent's state without notifying Application yet:
            // descendant selection must skip its tx, but retain it in the pool.
            database = commit(database, merkleized).await;
            let descendant = app
                .with_pool(&mempool)
                .propose(
                    (runtime.child("descendant"), next_consensus_context(&block)),
                    ancestry([&block, &genesis]),
                    fresh_batch(&database).await,
                    Input {
                        upstream: (),
                        provider: (),
                    },
                )
                .await
                .unwrap()
                .expect("descendant proposal");
            assert!(descendant.block.txs().is_empty());
            assert_eq!(mempool.test_transactions().await.len(), 1);
            app.finalized(
                (runtime.child("finalized"), block.context()),
                &block,
                (),
                database.reader(),
            )
            .await;
            assert!(mempool.test_transactions().await.is_empty());
            runtime.stop(0, None).await.unwrap();
        });
    }

    #[test]
    fn reconciliation_evicts_never_includable_general_transactions() {
        run_qmdb(|runtime| async move {
            let fixture = kernel_fixture(100).expect("kernel fixture");
            let mut app = Application::new(
                runtime.child("app"),
                crate::domain::TEST_NETWORK,
                commonware_cryptography::sha256::Digest::from([0; 32]),
                validator_key(0).public_key(),
                fixture.allocations.clone(),
                "orphan_eviction_app",
                ApplicationConfig {
                    page_cache_size: 1024,
                    page_cache_count: 8,
                },
            )
            .await;
            let database_context = runtime.child("database");
            let config = utxo_db_config("orphan_eviction_db", 1024, 8);
            let mut database =
                <UtxoDatabase<_> as DatabaseSet<_>>::init(database_context, config, None).await;
            let genesis = app.genesis_block();
            let mempool = app.mempool();
            // Only the two genesis allocations exist; every fixture below
            // funds coins beyond them, so admission succeeds but execution
            // reports a transient missing input forever.
            for index in 1..=GENERAL_MEMPOOL_CAPACITY {
                let orphan = kernel_fixture_at(10, (index * 2) as u16, 7, 8)
                    .expect("distinct missing-input fixture");
                assert_eq!(
                    mempool.test_submit(Transaction::Kernel(orphan.open)).await,
                    SubmitTxOutcome::Enqueued
                );
            }
            let newcomer = kernel_fixture_at(10, 400, 7, 8).expect("overflow fixture");
            assert_eq!(
                mempool
                    .test_submit(Transaction::Kernel(newcomer.open.clone()))
                    .await,
                SubmitTxOutcome::Full,
                "unexamined residents are never displaced",
            );

            // Finalizing empty blocks drives reconciliation over the pool.
            let empty_pool = Mempool::default();
            let mut parent = genesis;
            for (propose_label, finalized_label) in [
                ("orphan_propose_0", "orphan_finalized_0"),
                ("orphan_propose_1", "orphan_finalized_1"),
                ("orphan_propose_2", "orphan_finalized_2"),
                ("orphan_propose_3", "orphan_finalized_3"),
                ("orphan_propose_4", "orphan_finalized_4"),
                ("orphan_propose_5", "orphan_finalized_5"),
                ("orphan_propose_6", "orphan_finalized_6"),
                ("orphan_propose_7", "orphan_finalized_7"),
            ] {
                let proposed = app
                    .with_pool(&empty_pool)
                    .propose(
                        (
                            runtime.child(propose_label),
                            next_consensus_context(&parent),
                        ),
                        ancestry([&parent]),
                        fresh_batch(&database).await,
                        Input {
                            upstream: (),
                            provider: (),
                        },
                    )
                    .await
                    .unwrap()
                    .expect("empty proposal");
                database = commit(database, proposed.merkleized).await;
                app.finalized(
                    (runtime.child(finalized_label), proposed.block.context()),
                    &proposed.block,
                    (),
                    database.reader(),
                )
                .await;
                parent = proposed.block;
            }

            assert!(
                mempool.test_transactions().await.len() < GENERAL_MEMPOOL_CAPACITY,
                "repeated reconciliation must evict never-includable residents",
            );
            assert_eq!(
                mempool
                    .test_submit(Transaction::Kernel(newcomer.open))
                    .await,
                SubmitTxOutcome::Enqueued,
                "an executable submission is admitted after eviction",
            );
            runtime.stop(0, None).await.unwrap();
        });
    }

    #[test]
    fn proposal_and_verify_use_block_height_at_timeout_boundary() {
        run_qmdb(|runtime| async move {
            let fixture = kernel_fixture(3).expect("kernel fixture");
            let mut app = Application::new(
                runtime.child("app"),
                crate::domain::TEST_NETWORK,
                commonware_cryptography::sha256::Digest::from([0; 32]),
                validator_key(0).public_key(),
                fixture.allocations.clone(),
                "context_boundary_app",
                ApplicationConfig {
                    page_cache_size: 1024,
                    page_cache_count: 8,
                },
            )
            .await;
            let database_context = runtime.child("database");
            let database_config = utxo_db_config("context_boundary_db", 1024, 8);
            let mut database =
                <UtxoDatabase<_> as DatabaseSet<_>>::init(database_context, database_config, None)
                    .await;
            let genesis = app.genesis_block();

            let (open, remaining) = propose_from(
                &mut app,
                &runtime,
                &database,
                &genesis,
                vec![Transaction::Kernel(fixture.open.clone())],
                "propose_open",
            )
            .await;
            assert_eq!(remaining.len(), 1);
            assert!(matches!(
                open.block.txs(),
                [Transaction::Kernel(tx)] if tx == &fixture.open
            ));
            assert!(
                verifies_from(
                    &mut app,
                    &runtime,
                    &database,
                    &genesis,
                    &open.block,
                    "verify_open",
                )
                .await
            );
            let Proposed {
                block: open_block,
                merkleized,
            } = open;
            database = commit(database, merkleized).await;

            // Height 2 is timeout - 1: mutual close is accepted, while the
            // timeout close is time-healing and remains in the mempool.
            let (mutual_before_timeout, remaining) = propose_from(
                &mut app,
                &runtime,
                &database,
                &open_block,
                vec![Transaction::Kernel(fixture.mutual_close.clone())],
                "propose_mutual_before_timeout",
            )
            .await;
            assert_eq!(remaining.len(), 1);
            assert!(matches!(
                mutual_before_timeout.block.txs(),
                [Transaction::Kernel(tx)] if tx == &fixture.mutual_close
            ));
            assert!(
                verifies_from(
                    &mut app,
                    &runtime,
                    &database,
                    &open_block,
                    &mutual_before_timeout.block,
                    "verify_mutual_before_timeout",
                )
                .await
            );

            let (timeout_before_height, remaining) = propose_from(
                &mut app,
                &runtime,
                &database,
                &open_block,
                vec![Transaction::Kernel(fixture.timeout_close.clone())],
                "propose_timeout_before_height",
            )
            .await;
            assert!(timeout_before_height.block.txs().is_empty());
            assert!(matches!(
                remaining.as_slice(),
                [Transaction::Kernel(tx)] if tx == &fixture.timeout_close
            ));
            let early_timeout = candidate_block(
                &open_block,
                Transaction::Kernel(fixture.timeout_close.clone()),
            );
            assert!(
                !verifies_from(
                    &mut app,
                    &runtime,
                    &database,
                    &open_block,
                    &early_timeout,
                    "verify_timeout_before_height",
                )
                .await
            );

            let (empty_height_two, remaining) = propose_from(
                &mut app,
                &runtime,
                &database,
                &open_block,
                Vec::new(),
                "propose_empty_height_two",
            )
            .await;
            assert!(empty_height_two.block.txs().is_empty());
            assert!(remaining.is_empty());
            // A valid signature can fail only because a speculative branch
            // reached its expiry. Abandoning that branch must allow retry on
            // the shorter finalized ancestry, where it is still valid.
            let branch_pool = Mempool::default();
            branch_pool
                .test_submit(Transaction::Kernel(fixture.mutual_close.clone()))
                .await;
            let expired_branch = app
                .with_pool(&branch_pool)
                .propose(
                    (
                        runtime.child("expired_branch"),
                        next_consensus_context(&empty_height_two.block),
                    ),
                    ancestry([&empty_height_two.block, &open_block]),
                    empty_height_two.merkleized.new_batch(),
                    Input {
                        upstream: (),
                        provider: (),
                    },
                )
                .await
                .unwrap()
                .expect("expired speculative proposal");
            assert!(expired_branch.block.txs().is_empty());
            assert_eq!(branch_pool.test_transactions().await.len(), 1);
            let retry = app
                .with_pool(&branch_pool)
                .propose(
                    (
                        runtime.child("shorter_branch"),
                        next_consensus_context(&open_block),
                    ),
                    ancestry([&open_block]),
                    fresh_batch(&database).await,
                    Input {
                        upstream: (),
                        provider: (),
                    },
                )
                .await
                .unwrap()
                .expect("retry on finalized parent");
            assert!(
                matches!(retry.block.txs(), [Transaction::Kernel(tx)] if tx == &fixture.mutual_close)
            );
            let Proposed {
                block: height_two_block,
                merkleized,
            } = empty_height_two;
            database = commit(database, merkleized).await;

            // Height 3 is the timeout: mutual close is now ProofExpired and is
            // omitted (pruned at finalization), while timeout close becomes admissible.
            let (mutual_at_timeout, remaining) = propose_from(
                &mut app,
                &runtime,
                &database,
                &height_two_block,
                vec![Transaction::Kernel(fixture.mutual_close.clone())],
                "propose_mutual_at_timeout",
            )
            .await;
            assert!(mutual_at_timeout.block.txs().is_empty());
            assert_eq!(remaining.len(), 1);
            let expired_mutual = candidate_block(
                &height_two_block,
                Transaction::Kernel(fixture.mutual_close.clone()),
            );
            assert!(
                !verifies_from(
                    &mut app,
                    &runtime,
                    &database,
                    &height_two_block,
                    &expired_mutual,
                    "verify_mutual_at_timeout",
                )
                .await
            );

            let (timeout_at_height, remaining) = propose_from(
                &mut app,
                &runtime,
                &database,
                &height_two_block,
                vec![Transaction::Kernel(fixture.timeout_close.clone())],
                "propose_timeout_at_height",
            )
            .await;
            assert_eq!(remaining.len(), 1);
            assert!(matches!(
                timeout_at_height.block.txs(),
                [Transaction::Kernel(tx)] if tx == &fixture.timeout_close
            ));
            assert!(
                verifies_from(
                    &mut app,
                    &runtime,
                    &database,
                    &height_two_block,
                    &timeout_at_height.block,
                    "verify_timeout_at_height",
                )
                .await
            );
        });
    }
}
