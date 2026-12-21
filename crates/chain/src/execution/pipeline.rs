//! One durable execution pipeline for consensus and replication.
use super::store::{UtxoDatabase, UtxoReader, utxo_db_config};
use crate::indexer::ChainVerifier;
use crate::{
    ChainIndexer, HellasBlock, app::ApplicationFor, app::MarshalMailbox, config::Config,
    consensus::Verifier,
};
use commonware_consensus::{Heightable, simplex::marshal::standard::Standard};
use commonware_glue::stateful::{
    self, SyncPlan,
    db::{Publisher, SnapshotsOf, StateSyncSet, Subscriber, SyncEngineConfig},
};
use commonware_runtime::{Supervisor as _, tokio::Context};
use commonware_utils::{NZU64, NZUsize};
use std::{
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
};

/// Finalized blocks of QMDB history kept behind the active range.
const RETAINED_QMDB_BLOCKS: usize = 256;

pub(crate) type Execution<R, S> = stateful::Stateful<
    Context,
    ApplicationFor<S>,
    Standard<HellasBlock>,
    R,
    commonware_parallel::Sequential,
    crate::domain::PublicKey,
>;
pub(crate) type Snapshot = SnapshotsOf<UtxoDatabase<Context>, Context>;
pub(crate) type Snapshots = Subscriber<Snapshot>;
pub(crate) type Mailbox<S = Verifier> = stateful::Mailbox<Context, ApplicationFor<S>>;

pub(crate) fn init<R, S: ChainVerifier>(
    context: Context,
    application: ApplicationFor<S>,
    config: &Config,
    marshal: (
        MarshalMailbox<S>,
        commonware_consensus::simplex::marshal::core::Floor,
    ),
    plan: SyncPlan<Context, S, Standard<HellasBlock>>,
    sync: (R, Publisher<Snapshot>),
    retention: Option<NonZeroU64>,
) -> (Execution<R, S>, Mailbox<S>)
where
    R: Send + 'static,
    UtxoDatabase<Context>: StateSyncSet<Context, R>,
{
    stateful::Stateful::new(
        context.child("actor"),
        stateful::Config {
            provider: (),
            application,
            db_config: utxo_db_config("chain", config.page_cache_size, config.page_cache_count),
            marshal,
            mailbox_size: NonZeroUsize::new(config.mailbox_size).unwrap_or(NonZeroUsize::MIN),
            plan,
            resolvers: sync.0,
            snapshot_publisher: sync.1,
            strategy: commonware_parallel::Sequential,
            sync_config: SyncEngineConfig {
                fetch_batch_size: NZU64!(64),
                apply_batch_size: NZU64!(1024),
                max_outstanding_requests: NZUsize!(8),
            },
            // QMDB must retain the ack window for crash recovery. The archive's
            // independent retention cap keeps the complete archive by default.
            // QMDB keeps 256 blocks of history for full-node state sync and
            // recovery across archive acknowledgments.
            // Stateful requires marshal to retain at least as many blocks as QMDB.
            prune_config: Some(stateful::PruneConfig {
                maintenance_interval: NZUsize!(64),
                retained_marshal_blocks: retention
                    .map_or(0, |n| {
                        usize::try_from(n.get())
                            .unwrap_or(usize::MAX)
                            .saturating_sub(2)
                    })
                    .max(RETAINED_QMDB_BLOCKS),
                retained_qmdb_blocks: RETAINED_QMDB_BLOCKS,
            }),
        },
    )
}

#[derive(Clone)]
pub(crate) struct Publication<S: commonware_cryptography::certificate::Verifier = Verifier> {
    pub(crate) archive: ChainIndexer<S>,
    pub(crate) retention: Option<NonZeroU64>,
    pub(crate) readiness: Arc<crate::node::Readiness>,
    #[cfg(feature = "indexer-api")]
    pub(crate) index: Option<crate::edge_index::Publication>,
}
impl<S: commonware_cryptography::certificate::Verifier> Publication<S> {
    #[cfg(feature = "indexer-api")]
    pub(crate) async fn fail(
        &self,
        block: &HellasBlock,
        operation: &'static str,
        error: impl std::fmt::Display,
    ) -> ! {
        self.readiness.fail(crate::node::Error::Execution {
            height: block.height().get(),
            operation,
            reason: error.to_string(),
        });
        // Notify the supervisor
        // and wait for cancellation before acknowledging the block.
        std::future::pending().await
    }

    pub(crate) async fn finalized(&self, block: &HellasBlock) {
        #[cfg(feature = "indexer-api")]
        if let Some(index) = &self.index
            && let Err(error) = index.finalized(block)
        {
            self.fail(block, "index publication", error).await;
        }
        if let Some(retain) = self.retention {
            // Two blocks are needed by Stateful's one-ack recovery window.
            self.archive.retain_from(
                block.height().get().saturating_sub(retain.get() - 1),
                block.height().get().saturating_sub(retain.get().max(2) - 1),
            );
        }
        self.readiness.advance(None, block.height().get());
    }
}

/// All execution roles share the directory lock and provisioned chain identity.
pub(crate) fn lock(directory: &hellas_private::StoreLocation) -> std::io::Result<std::fs::File> {
    std::fs::create_dir_all(directory)?;
    let file = hellas_private::open_lock_beside(&directory.join("node"))?;
    file.try_lock().map_err(std::io::Error::other)?;
    // A bootstrap interrupted before state sync may have only the genesis probe.
    if directory
        .join("chain_utxo_grafted_metadata_v4")
        .try_exists()?
        || directory
            .join("chain_genesis_probe_utxo_grafted_metadata_v4")
            .try_exists()?
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "incompatible v4 chain state at {}. Keep the old data and use a fresh network ID and genesis",
                directory.display()
            ),
        ));
    }
    Ok(file)
}
pub(crate) fn verify_floor<P, S: ChainVerifier>(
    plan: &SyncPlan<Context, S, Standard<HellasBlock>>,
    provider: &P,
) -> Result<(), crate::QueryError>
where
    P: commonware_cryptography::certificate::Provider<
            Scope = commonware_consensus::types::Epoch,
            Verifier = S,
        >,
{
    if let Some(floor) = plan.floor() {
        let scheme = provider
            .verifier(floor.proposal.round.epoch())
            .ok_or_else(|| {
                crate::QueryError::StateUnavailable("floor epoch is not provisioned".into())
            })?;
        if !floor.verify(
            &mut rand::rng(),
            scheme.as_ref(),
            &commonware_parallel::Sequential,
        ) {
            return Err(crate::QueryError::StateUnavailable(
                "floor certificate is invalid".into(),
            ));
        }
    }
    Ok(())
}

/// Stateful owns recovery; restore only the cursor of its authenticated database.
pub(crate) async fn restore(
    archive: &ChainIndexer<impl ChainVerifier>,
    database: &UtxoReader<Context>,
    owner: &crate::owner_index::OwnerIndex,
    startup: Option<commonware_consensus::types::Height>,
    genesis: &HellasBlock,
) -> Result<u64, crate::QueryError> {
    use commonware_consensus::types::Height;
    // Pin execution before sampling heights so replay cannot outrun the recovery window.
    let reader = database
        .read()
        .await
        .map_err(|_| crate::QueryError::ChannelClosed)?;
    let processed = archive.marshal.get_processed().await.map(|p| p.height());
    let height = startup
        .into_iter()
        .chain(processed)
        .map(|h| h.get())
        .chain([owner.cursor().height])
        .max()
        .unwrap_or(0);
    // At most one finalized application can precede marshal's durable ack.
    for candidate in [height.saturating_add(1), height] {
        let block = if candidate == 0 {
            Some(genesis.clone())
        } else {
            archive
                .marshal
                .get_block(Height::new(candidate))
                .await
                .map(|b| b.inner().clone())
        };
        if let Some(block) = block
            && reader.root() == block.state_root()
            && block.sync_target()
                == <super::store::UtxoDb<Context> as commonware_glue::stateful::db::ManagedDb<
                    Context,
                >>::sync_target(&reader)
            && super::owner_tree::stored_root(&reader)
                .await
                .map_err(|e| crate::QueryError::StateUnavailable(e.to_string()))?
                == block.owner_root()
        {
            owner.publish_cursor(&block);
            return Ok(candidate);
        }
    }
    Err(crate::QueryError::StateUnavailable(
        "executed checkpoint differs from archive".into(),
    ))
}
