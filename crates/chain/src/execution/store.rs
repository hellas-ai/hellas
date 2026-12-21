use crate::domain::{Object, ObjectId};
use commonware_cryptography::{Sha256, sha256::Digest};
use commonware_glue::stateful::db::ManagedDb;
#[cfg(any(feature = "validator", feature = "full-node"))]
use commonware_glue::stateful::db::Single;
use commonware_parallel::Sequential;
use commonware_runtime::{Spawner, buffer::paged::CacheRef};
use commonware_storage::{
    Context as StorageContext,
    journal::authenticated::Config as MerkleConfig,
    journal::contiguous::fixed::Config as FixedLogConfig,
    mmr,
    qmdb::current::ordered::fixed::{Config as FixedConfig, Db as CurrentFixedDb},
    translator::EightCap,
};
use std::num::{NonZeroU16, NonZeroU64, NonZeroUsize};

pub type UtxoDb<E> =
    CurrentFixedDb<mmr::Family, E, ObjectId, Object, Sha256, EightCap, 32, Sequential>;
/// The execution actor owns the writer. Subscribers receive read-only handles.
#[cfg(any(feature = "validator", feature = "full-node"))]
pub type UtxoDatabase<E> = Single<UtxoDb<E>>;
#[cfg(any(feature = "validator", feature = "full-node"))]
pub type UtxoReader<E> = commonware_glue::stateful::db::Reader<UtxoDb<E>>;
pub type UtxoDbConfig = FixedConfig<EightCap, Sequential>;
pub use crate::block::UtxoSyncTarget;

const ITEMS_PER_BLOB: NonZeroU64 = NonZeroU64::new(256).unwrap();
const WRITE_BUFFER: NonZeroUsize = NonZeroUsize::new(8192).unwrap();
const INIT_BUFFER: NonZeroUsize = NonZeroUsize::new(1 << 21).unwrap();

pub const DEFAULT_PAGE_CACHE_SIZE: NonZeroU16 = NonZeroU16::new(4096).unwrap();
pub const DEFAULT_PAGE_CACHE_COUNT: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

pub fn utxo_db_config(
    partition_prefix: &str,
    page_cache_size: u16,
    page_cache_count: usize,
) -> UtxoDbConfig {
    let page_cache_size = NonZeroU16::new(page_cache_size).unwrap_or(DEFAULT_PAGE_CACHE_SIZE);
    let page_cache_count = NonZeroUsize::new(page_cache_count).unwrap_or(DEFAULT_PAGE_CACHE_COUNT);
    let page_cache = CacheRef::new(page_cache_size, page_cache_count);

    FixedConfig {
        merkle: MerkleConfig {
            partition: format!("{partition_prefix}_utxo_mmr_metadata_v5"),
            resident_height: Default::default(),
            replay_buffer: INIT_BUFFER,
            strategy: Sequential,
        },
        log: FixedLogConfig {
            partition: format!("{partition_prefix}_utxo_log_journal_v5"),
            items_per_blob: ITEMS_PER_BLOB,
            page_cache,
            write_buffer: WRITE_BUFFER,
            replay_buffer: INIT_BUFFER,
        },
        grafted_metadata_partition: format!("{partition_prefix}_utxo_grafted_metadata_v5"),
        translator: EightCap,
        init_buffer: INIT_BUFFER,
        init_concurrency: NonZeroUsize::MIN,
    }
}

pub async fn empty_state<E>(
    context: E,
    partition_prefix: &str,
    page_cache_size: u16,
    page_cache_count: usize,
) -> (Digest, UtxoSyncTarget)
where
    E: StorageContext + Spawner,
{
    let config = utxo_db_config(
        &format!("{partition_prefix}_genesis_probe"),
        page_cache_size,
        page_cache_count,
    );
    let db = UtxoDb::init(context, config, None)
        .await
        .expect("genesis probe database must initialize");
    let state_root = db.root();
    let sync_target = <UtxoDb<E> as ManagedDb<E>>::sync_target(&db);
    (state_root, sync_target)
}

/// Project the sealed batch in log order. Compaction can repeat a live value,
/// and deleting an unindexed owner key is a no-op in the public table.
#[cfg(feature = "indexer-api")]
pub(crate) fn public_changes(
    ops: &[commonware_storage::qmdb::current::ordered::fixed::Operation<
        mmr::Family,
        ObjectId,
        Object,
    >],
) -> Vec<(ObjectId, Option<Object>)> {
    use commonware_storage::qmdb::any::operation::Operation;
    ops.iter()
        .filter_map(|op| match op {
            Operation::Update(update) if !matches!(update.value, Object::OwnerData(_)) => {
                Some((update.key, Some(update.value)))
            }
            Operation::Delete(key) => Some((*key, None)),
            _ => None,
        })
        .collect()
}
