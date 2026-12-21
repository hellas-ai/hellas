//! One light client, as a paid endpoint's chain.
//!
//! A paid endpoint needs two things from a chain and no more: one
//! coherent, proof-checked read of its channels' objects at a certified
//! block ([`FinalizedWorkView`]), and somewhere to hand a transaction
//! ([`TxSink`]). [`WorkBlocks`] is the one type that pairs them over a
//! light client, so the read and the submission cannot be pointed at two
//! different chains, and it refuses any read older than what the
//! journal it serves already holds.

use hellas_channel::work::WorkService;
use hellas_channel::work_close::{BlockSourceError, CatchUpError, CloseProgress, TxSink};
use hellas_kernel::Tx;

use crate::SubmitTxOutcome;
use crate::domain::Transaction;
use crate::light_client::{LightClient, QueryError};
use crate::work_view::{FinalizedWorkView, WorkChannelQuery, WorkChannelSnapshot};

/// One light client, as a paid endpoint's chain.
///
/// The client must authenticate each read on the same pinned consensus
/// chain: a remote client with an independently authenticated consensus
/// verifier, or a validating node's own. This adapter does not turn an
/// unverified remote connection into trusted evidence.
#[derive(Clone, Debug)]
pub struct WorkBlocks<C> {
    client: C,
    min_height: u64,
}

impl<C: LightClient> WorkBlocks<C> {
    /// Reads and submits for a paid endpoint through `client`.
    pub const fn new(client: C) -> Self {
        Self {
            client,
            min_height: 0,
        }
    }

    /// A persisted journal must never interpret absence at an earlier root.
    #[must_use]
    pub fn with_min_height(mut self, height: u64) -> Self {
        self.min_height = self.min_height.max(height);
        self
    }

    /// Returns the light client this adapter reads and submits through.
    pub const fn client(&self) -> &C {
        &self.client
    }
}

impl From<QueryError> for BlockSourceError {
    fn from(error: QueryError) -> Self {
        Self::new(error.to_string())
    }
}

/// Drives the journal's expiry, turn and settlement duties against this finalized read.
///
/// # Errors
/// Returns a journal, proof or submission error from the close driver.
pub async fn advance_paid_work_clock<T: TxSink + ?Sized + Sync>(
    service: &WorkService,
    snapshot: &WorkChannelSnapshot,
    sink: &T,
) -> Result<CloseProgress, CatchUpError> {
    service
        .advance_close(&snapshot.observed_channel(), sink)
        .await
}

impl<C: LightClient + FinalizedWorkView> FinalizedWorkView for WorkBlocks<C> {
    async fn work_channel_snapshot(
        &self,
        query: WorkChannelQuery,
    ) -> Result<Option<crate::light_client::Verified<WorkChannelSnapshot>>, QueryError> {
        let snapshot = self.client.work_channel_snapshot(query).await?;
        if snapshot.as_ref().map_or(0, |value| value.block().height) < self.min_height {
            return Err(QueryError::StateUnavailable(format!(
                "chain is behind persisted journal height {}",
                self.min_height
            )));
        }
        Ok(snapshot)
    }
}

impl<C: LightClient> TxSink for WorkBlocks<C> {
    async fn submit(&self, tx: Tx) -> Result<SubmitTxOutcome, BlockSourceError> {
        self.client
            .submit_tx(Transaction::Kernel(tx))
            .await
            .map_err(|error| BlockSourceError::new(error.to_string()))
    }
}

#[cfg(all(test, feature = "validator"))]
pub(crate) mod test_channel;

#[cfg(all(test, feature = "validator"))]
mod tests {
    use super::*;
    use crate::{
        HellasBlock,
        app::Mempool,
        config::Config,
        domain::{KERNEL_FEES, SettlementKey, TEST_NETWORK},
        execution::{
            ChainVerifier, execute_all,
            store::{UtxoDatabase, utxo_db_config},
            test_support::{
                commit, consensus_fixture, finality_envelope, fresh_batch, index_genesis, run_qmdb,
            },
        },
        indexer::fixtures::spawn_archive,
        light_client::ConsensusInfo,
        owner_index::{ApplyOutcome, OwnerIndex},
        rpc::LocalLightClient,
    };
    use commonware_consensus::{
        CertifiableBlock as _,
        simplex::types::Context,
        types::{Epoch, Height, Round, View},
    };
    use commonware_cryptography::Digestible as _;
    use commonware_glue::stateful::db::{DatabaseSet, Merkleized as _, Unmerkleized as _};
    use commonware_runtime::{Handle, Supervisor as _};
    use hellas_channel::test_support::current;
    use hellas_channel::work_open::{SetupDriveError, SetupProgress, advance_setup, setup_query};
    use hellas_kernel::{
        BlockHash, BlockHeight, Context as KernelContext, Secp256k1Verifier, Side,
    };

    struct RefusingSink;
    impl TxSink for RefusingSink {
        async fn submit(&self, _: Tx) -> Result<SubmitTxOutcome, BlockSourceError> {
            Err(BlockSourceError::new("submission unavailable"))
        }
    }
    /// One node: a database, the kernel over it, an owner index, an
    /// indexer of finalized blocks, and a mempool.
    struct Chain {
        database: Option<UtxoDatabase<commonware_runtime::tokio::Context>>,
        index: OwnerIndex,
        indexer: crate::indexer::fixtures::ArchiveSource,
        mempool: Mempool,
        fixture: crate::execution::test_support::ConsensusFixture,
        allocations: Vec<(SettlementKey, u64)>,
        head: HellasBlock,
        height: u64,
        /// How many mempool entries earlier blocks already carried.
        /// Nothing else drains this mempool, so everything past it is
        /// what the driver submitted since.
        sealed: usize,
        indexer_task: Handle<()>,
    }

    impl Chain {
        async fn start(runtime: commonware_runtime::tokio::Context, name: &str) -> Self {
            let indexer_context = runtime.child("chain_indexer");
            let config = utxo_db_config(name, 1024, 8);
            let database = <UtxoDatabase<_> as DatabaseSet<_>>::init(runtime, config, None).await;
            let allocations = test_channel::allocations().to_vec();
            let genesis = index_genesis();
            let fixture = consensus_fixture(97);
            let (indexer, task) = spawn_archive(
                indexer_context,
                name,
                Config {
                    mailbox_size: 32,
                    replay_buffer: 32,
                    write_buffer: 32,
                    page_cache_size: 1024,
                    page_cache_count: 8,
                    ..Config::default()
                },
                fixture.verifier.clone(),
                genesis.clone(),
            )
            .await
            .expect("chain indexer");
            let index = OwnerIndex::new(TEST_NETWORK, &genesis, allocations.clone());
            Self {
                database: Some(database),
                index,
                indexer,
                mempool: Mempool::default(),
                fixture,
                allocations,
                head: genesis,
                height: 0,
                sealed: 0,
                indexer_task: task,
            }
        }

        async fn shutdown(self) {
            self.indexer_task.abort();
            let _ = self.indexer_task.await;
        }

        fn light_client(&self) -> LocalLightClient {
            LocalLightClient::new(
                self.database.as_ref().unwrap().reader(),
                self.index.clone(),
                self.mempool.clone(),
                self.indexer.archive.clone(),
                ConsensusInfo {
                    validators: Vec::new(),
                    threshold_identity: Vec::new(),
                    network_id: TEST_NETWORK.as_str().to_string(),
                },
            )
        }

        /// Puts everything submitted since the last block into the next
        /// one, executes it, finalizes it, and indexes it.
        async fn seal(&mut self) -> HellasBlock {
            let pending = self.mempool.test_transactions().await;
            let mut fresh = Vec::new();
            fresh.extend_from_slice(&pending[self.sealed..]);
            self.sealed = pending.len();
            self.height += 1;

            let database = self.database.take().unwrap();
            let batches = fresh_batch(&database).await;
            let batches = execute_all(
                KernelContext::with_fees(
                    TEST_NETWORK,
                    BlockHeight::new(self.height),
                    BlockHash::from_bytes([0; BlockHash::LENGTH]),
                    KERNEL_FEES,
                ),
                &ChainVerifier::new(),
                &fresh,
                &self.allocations,
                batches,
            )
            .await
            .expect("the block executes");
            let merkleized = batches.merkleize().await.expect("state merkleizes");
            let root = merkleized.root();
            let block = HellasBlock::new(
                Context {
                    round: Round::new(Epoch::zero(), View::new(self.height)),
                    leader: self.fixture.leaders[0].clone(),
                    parent: (self.head.context().round.view(), self.head.digest()),
                },
                self.head.digest(),
                Height::new(self.height),
                self.height * 1_000,
                root,
                merkleized.target(),
                fresh,
            );
            self.indexer
                .publish_proof(block.clone(), &finality_envelope(&self.fixture, &block))
                .await
                .expect("finalized ingest");
            self.database = Some(commit(database, merkleized).await);
            assert_eq!(
                self.index.apply_finalized(&block),
                Ok(ApplyOutcome::Applied)
            );
            self.head = block.clone();
            block
        }
    }

    #[test]
    fn signed_open_recovers_and_mounts_both_journals_at_one_finalized_root() {
        run_qmdb(|runtime| async move {
            let mut chain = Chain::start(runtime, "paid_setup_recovery").await;
            chain.seal().await;
            let blocks = WorkBlocks::new(chain.light_client());
            let (setup, descriptor) = test_channel::offer(&chain.allocations);
            let a = tempfile::tempdir().unwrap();
            let b = tempfile::tempdir().unwrap();
            let mut payer = test_channel::journal(a.path(), Side::A, &setup, &descriptor).await;
            let mut worker = test_channel::journal(b.path(), Side::B, &setup, &descriptor).await;
            let verifier = Secp256k1Verifier::new();
            let query = setup_query(worker.state()).unwrap();
            let keys = WorkChannelQuery {
                edge: query.edge,
                funding: query.funding.clone(),
            };
            assert!(matches!(
                blocks
                    .clone()
                    .with_min_height(2)
                    .work_channel_snapshot(keys.clone())
                    .await,
                Err(QueryError::StateUnavailable(_))
            ));
            let before = blocks
                .work_channel_snapshot(keys.clone())
                .await
                .unwrap()
                .unwrap()
                .finalized_setup(&query)
                .unwrap();
            assert_eq!(before.live_funding, query.funding);
            assert!(matches!(
                advance_setup(&before, &RefusingSink, &mut worker, &verifier, current()).await,
                Err(SetupDriveError::Source(_))
            ));
            assert!(worker.state().open_submission_pending());
            worker.close().await;
            drop(worker);
            let mut worker = test_channel::reopen(b.path(), Side::B, &setup).await;
            assert_eq!(
                advance_setup(&before, &blocks, &mut worker, &verifier, current())
                    .await
                    .unwrap()
                    .progress,
                SetupProgress::Submitted {
                    outcome: SubmitTxOutcome::Enqueued
                }
            );
            let opened = chain.seal().await;
            assert_eq!(opened.txs().len(), 1);
            let read = blocks
                .work_channel_snapshot(keys)
                .await
                .unwrap()
                .unwrap()
                .finalized_setup(&query)
                .unwrap();
            assert!(read.live_funding.is_empty());
            let expected = hellas_channel::work_store::SetupOrigin {
                edge: setup.edge(),
                height: 2,
                payload: opened.digest().into(),
            };
            for store in [&mut payer, &mut worker] {
                let result = advance_setup(&read, &blocks, store, &verifier, current())
                    .await
                    .unwrap();
                assert_eq!(result.progress, SetupProgress::Complete(expected));
                assert_eq!(result.mounted.unwrap().state().side(), store.side());
            }
            assert!(descriptor.check_ready(&read.observed_channel()).is_ok());
            chain.shutdown().await;
        });
    }
}
