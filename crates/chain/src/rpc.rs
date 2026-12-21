//! Local implementation of the light-client query interface.

#[cfg(feature = "validator")]
use crate::app::{CHANNEL_MEMPOOL_CAPACITY, Mempool, MempoolEntry};
#[cfg(feature = "validator")]
use crate::domain::{ObjectKind, edge_object_id, registry_chunk_object_id};
#[cfg(feature = "validator")]
use hellas_kernel::channel_record_slot;
#[cfg(feature = "validator")]
use std::collections::{BTreeMap, btree_map::Entry};

use crate::domain::{Object, ObjectId, SettlementKey, Transaction};
use crate::{
    execution::store::{UtxoDb, UtxoReader},
    indexer::ChainIndexer,
    light_client::{
        ConsensusInfo, FinalizedBlock, FinalizedBlockQuery, LatestBlock, LightClient,
        ObjectSnapshot, QueryError, Verified,
    },
    owner_index::{OwnerCursor, OwnerIndex},
    work_view::{FinalizedWorkView, WorkChannelQuery, WorkChannelSnapshot},
};
use commonware_codec::DecodeExt as _;
use commonware_cryptography::sha256::Digest;
use hellas_kernel::NetworkId;
#[cfg(feature = "validator")]
use hellas_kernel::{
    Batch as KernelBatch, BlockHash, BlockHeight, Coin as KernelCoin, CoinId,
    Context as KernelContext, Edge, EdgeId, InsertError, KernelResult, RegistryChunk,
    RegistryChunkId,
};
use hellas_rpc::SubmitTxOutcome;

fn digest_from_proto(bytes: Vec<u8>, field: &str) -> Result<Digest, QueryError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| QueryError::InvalidTransaction(format!("{field} must be 32 bytes")))?;
    Ok(Digest::from(bytes))
}

fn owner_from_proto(bytes: Vec<u8>) -> Result<SettlementKey, QueryError> {
    let bytes = bytes
        .try_into()
        .map_err(|_| QueryError::InvalidTransaction("owner must be 33 bytes".into()))?;
    Ok(SettlementKey::from_bytes(bytes))
}
#[cfg(feature = "validator")]
use hellas_rpc::observe::{LEVEL, TARGET, Timing};

/// In-process [`LightClient`] backed by the local application handle.
#[derive(Clone)]
pub struct LocalLightClient<S: crate::indexer::ChainVerifier = crate::consensus::Verifier> {
    databases: UtxoReader<commonware_runtime::tokio::Context>,
    owner_index: OwnerIndex,
    ingress: TransactionIngress,
    #[cfg(feature = "full-node")]
    readiness: Option<std::sync::Arc<crate::node::Readiness>>,
    chain_indexer: ChainIndexer<S>,
    consensus_info: ConsensusInfo,
    /// A full node's network, which also holds its runtime alive for reads.
    #[cfg(feature = "full-node")]
    history: Option<crate::node::replication::Network>,
}

#[derive(Clone)]
enum TransactionIngress {
    #[cfg(feature = "validator")]
    Mempool(Mempool),
    /// Forwarding waits on the node's runtime clock.
    #[cfg(feature = "full-node")]
    Validators {
        addresses: std::sync::Arc<[String]>,
        runtime: std::sync::Arc<crate::node::RuntimeGuard>,
    },
}

impl<S: crate::indexer::ChainVerifier> LocalLightClient<S> {
    #[cfg(feature = "indexer-api")]
    pub(crate) fn executed_cursor(&self) -> OwnerCursor {
        self.owner_index.cursor()
    }

    #[cfg(feature = "validator")]
    pub fn new(
        databases: UtxoReader<commonware_runtime::tokio::Context>,
        owner_index: OwnerIndex,
        mempool: Mempool,
        chain_indexer: ChainIndexer<S>,
        consensus_info: ConsensusInfo,
    ) -> Self {
        Self {
            databases,
            owner_index,
            ingress: TransactionIngress::Mempool(mempool),
            #[cfg(feature = "full-node")]
            readiness: None,
            chain_indexer,
            consensus_info,
            #[cfg(feature = "full-node")]
            history: None,
        }
    }

    #[cfg(feature = "full-node")]
    pub(crate) fn full_node(
        databases: UtxoReader<commonware_runtime::tokio::Context>,
        owner_index: OwnerIndex,
        chain_indexer: ChainIndexer<S>,
        consensus_info: ConsensusInfo,
        validators: Vec<String>,
        runtime: std::sync::Arc<crate::node::RuntimeGuard>,
        readiness: std::sync::Arc<crate::node::Readiness>,
    ) -> Self {
        Self {
            databases,
            owner_index,
            chain_indexer,
            consensus_info,
            ingress: TransactionIngress::Validators {
                addresses: validators.into(),
                runtime,
            },
            readiness: Some(readiness),
            #[cfg(feature = "full-node")]
            history: None,
        }
    }

    #[cfg(feature = "full-node")]
    pub(crate) fn retain_node(mut self, history: crate::node::replication::Network) -> Self {
        self.history = Some(history);
        self
    }

    // Callers: the devnet harness and the node's integration tests.
    #[cfg(all(
        feature = "full-node",
        any(
            feature = "test-support",
            all(test, any(feature = "validator", feature = "integration-tests"))
        )
    ))]
    pub(crate) async fn committed_root_for_test(&self) -> Digest {
        self.databases.read().await.expect("live database").root()
    }

    fn require_ready(&self) -> Result<(), QueryError> {
        #[cfg(feature = "full-node")]
        if let Some(readiness) = &self.readiness {
            readiness.check()?;
        }
        Ok(())
    }

    #[cfg(feature = "validator")]
    fn mempool(&self) -> &Mempool {
        match &self.ingress {
            TransactionIngress::Mempool(pool) => pool,
            #[cfg(feature = "full-node")]
            TransactionIngress::Validators { .. } => unreachable!("full nodes forward submissions"),
        }
    }

    #[cfg(feature = "validator")]
    async fn submit_general(&self, tx: Transaction) -> SubmitTxOutcome {
        self.mempool()
            .inner
            .lock()
            .await
            .admit_general(MempoolEntry::new(tx))
    }

    #[cfg(feature = "validator")]
    async fn submit_channel_move(
        &self,
        response: hellas_kernel::Move,
        slot: crate::domain::ChannelSlot,
    ) -> Result<SubmitTxOutcome, QueryError> {
        let Some(network) = NetworkId::new(&self.consensus_info.network_id) else {
            return Err(QueryError::StateUnavailable(format!(
                "network id `{}` does not fit a kernel NetworkId",
                self.consensus_info.network_id
            )));
        };
        let transaction = Transaction::Kernel(hellas_kernel::Tx::move_action(response.clone()));
        let incoming = MempoolEntry::new(transaction);

        // Hold one finalized reader across authentication, the resident sweep,
        // and insertion. An unauthenticated newcomer is checked before taking
        // the mempool lock, so it cannot make the node reverify residents.
        let reader = self
            .databases
            .read()
            .await
            .map_err(|_| QueryError::ChannelClosed)?;
        let state_root = reader.root();
        let cursor = self.owner_index.cursor();
        if cursor.height == 0 {
            return Err(QueryError::StateUnavailable(
                "no finalized application state is available".to_string(),
            ));
        }
        if cursor.state_root != state_root {
            return Err(QueryError::StateUnavailable(
                "owner index and application state are not synchronized".to_string(),
            ));
        }
        let Some(admission_height) = cursor.height.checked_add(1) else {
            return Err(QueryError::StateUnavailable(
                "finalized height has no successor for response admission".to_string(),
            ));
        };
        let context = KernelContext::with_fees(
            network,
            BlockHeight::new(admission_height),
            BlockHash::from_bytes(cursor.payload.0),
            crate::domain::KERNEL_FEES,
        );

        let mut batch = ResponseAdmissionBatch::default();
        let incoming_edge = response.edge;
        batch.load(&reader, network, incoming_edge).await?;

        let verifier = crate::execution::ChainVerifier::new();
        // `validation_ms`: the extracted response validator. An admitted and
        // a rejected response both paid for it, so both are sampled; the
        // rejection is validation that ran.
        let validated = Timing::start();
        let admissible = response.validate(context, &verifier, &batch).is_ok();
        if let Some(ms) = validated.ms() {
            let start_id = match &response.action {
                hellas_kernel::ChannelAction::Raise { start_id, .. }
                | hellas_kernel::ChannelAction::Concede { start_id, .. }
                | hellas_kernel::ChannelAction::Exit { start_id, .. } => Some(start_id),
                _ => None,
            };
            tracing::event!(
                name: "validation_ms",
                target: TARGET,
                LEVEL,
                edge = ?incoming_edge,
                slot = ?slot,
                start_id = ?start_id,
                admissible,
                ms,
            );
        }
        if !admissible {
            return Ok(SubmitTxOutcome::ValidationRejected);
        }

        // Serialize the sweep and insertion only after the newcomer has
        // authenticated. Residents are still judged against the same reader.
        let mut mempool = self.mempool().inner.lock().await;
        let residents: Vec<EdgeId> = mempool
            .channel_moves
            .values()
            .filter_map(|entry| {
                entry
                    .transaction
                    .channel_move()
                    .map(|(action, _)| action.edge)
            })
            .collect();
        for edge in residents {
            batch.load(&reader, network, edge).await?;
        }

        mempool.channel_moves.retain(|_, resident| {
            resident
                .transaction
                .channel_move()
                .is_some_and(|(response, _)| response.validate(context, &verifier, &batch).is_ok())
        });
        if let Some(resident) = mempool.channel_moves.get(&slot) {
            if resident.digest == incoming.digest {
                return Ok(SubmitTxOutcome::Duplicate);
            }
            if incoming.transaction.raised_floor() <= resident.transaction.raised_floor() {
                return Ok(SubmitTxOutcome::Full);
            }
        } else if mempool
            .channel_moves
            .keys()
            .filter(|key| key.is_answer() == slot.is_answer())
            .count()
            >= CHANNEL_MEMPOOL_CAPACITY
        {
            return Ok(SubmitTxOutcome::Full);
        }
        mempool.channel_moves.insert(slot, incoming);
        Ok(SubmitTxOutcome::Enqueued)
    }
}

#[cfg(feature = "validator")]
#[derive(Default)]
struct ResponseAdmissionBatch {
    edges: BTreeMap<EdgeId, Edge>,
    registry: BTreeMap<RegistryChunkId, RegistryChunk>,
}

#[cfg(feature = "validator")]
impl ResponseAdmissionBatch {
    /// Reads the edge and record slot a move on `edge` is judged against, once.
    async fn load(
        &mut self,
        reader: &UtxoDb<commonware_runtime::tokio::Context>,
        network: NetworkId,
        edge: EdgeId,
    ) -> Result<(), QueryError> {
        if let Entry::Vacant(slot) = self.edges.entry(edge) {
            match reader.get(&edge_object_id(edge)).await.map_err(|error| {
                QueryError::StateUnavailable(format!("edge read failed: {error:?}"))
            })? {
                Some(Object::Edge(edge)) => {
                    slot.insert(edge);
                }
                Some(object) => {
                    return Err(QueryError::WrongObjectKind {
                        expected: ObjectKind::Edge,
                        actual: object.kind(),
                    });
                }
                None => {}
            }
        }
        let record = channel_record_slot(network, edge);
        if let Entry::Vacant(slot) = self.registry.entry(record) {
            match reader
                .get(&registry_chunk_object_id(record))
                .await
                .map_err(|error| {
                    QueryError::StateUnavailable(format!("registry read failed: {error:?}"))
                })? {
                Some(Object::RegistryChunk(chunk)) => {
                    slot.insert(chunk);
                }
                Some(object) => {
                    return Err(QueryError::WrongObjectKind {
                        expected: ObjectKind::RegistryChunk,
                        actual: object.kind(),
                    });
                }
                None => {}
            }
        }
        Ok(())
    }
}

#[cfg(feature = "validator")]
impl KernelBatch for ResponseAdmissionBatch {
    fn coin(&self, _id: CoinId) -> Option<KernelCoin> {
        None
    }
    fn insert_coin(&mut self, _id: CoinId, _coin: KernelCoin) -> KernelResult<(), InsertError> {
        Err(InsertError::Unavailable)
    }
    fn remove_coin(&mut self, _id: CoinId) -> Option<KernelCoin> {
        None
    }
    fn edge(&self, id: EdgeId) -> Option<Edge> {
        self.edges.get(&id).copied()
    }
    fn insert_edge(&mut self, _id: EdgeId, _edge: Edge) -> KernelResult<(), InsertError> {
        Err(InsertError::Unavailable)
    }
    fn remove_edge(&mut self, _id: EdgeId) -> Option<Edge> {
        None
    }
    fn registry_chunk(&self, id: RegistryChunkId) -> Option<RegistryChunk> {
        self.registry.get(&id).copied()
    }
    fn insert_registry_chunk(
        &mut self,
        _id: RegistryChunkId,
        _chunk: RegistryChunk,
    ) -> KernelResult<(), InsertError> {
        Err(InsertError::Unavailable)
    }
    fn remove_registry_chunk(&mut self, _id: RegistryChunkId) -> Option<RegistryChunk> {
        None
    }
    fn commit(self) {}
}

/// The finalized block whose state `reader` holds. Glue commits a finalized
/// block, then calls `App::finalized`, which publishes its owner cursor, and
/// commits nothing else until that returns. Under the read guard the state is
/// therefore the published cursor's block or the next finalized block.
async fn coherent_reader<'a>(
    databases: &'a UtxoReader<commonware_runtime::tokio::Context>,
    owner_index: &OwnerIndex,
    chain_indexer: &ChainIndexer<impl crate::indexer::ChainVerifier>,
) -> Result<
    (
        commonware_glue::stateful::db::ReadGuard<'a, UtxoDb<commonware_runtime::tokio::Context>>,
        OwnerCursor,
    ),
    QueryError,
> {
    let reader = databases
        .read()
        .await
        .map_err(|_| QueryError::ChannelClosed)?;
    let cursor = owner_index.cursor();
    if reader.root() == cursor.state_root {
        return Ok((reader, cursor));
    }
    // Marshal reports blocks without awaiting the application, so this lookup
    // cannot wait on the commit that the read guard holds back.
    let next = chain_indexer
        .get_finalized_block(FinalizedBlockQuery::Height(cursor.height.saturating_add(1)))
        .await?
        .map(|block| block.snapshot)
        .filter(|next| next.state_root == reader.root())
        .ok_or_else(|| {
            QueryError::StateUnavailable("database state is not a finalized block".into())
        })?;
    Ok((
        reader,
        OwnerCursor {
            height: next.height,
            payload: next.payload,
            state_root: next.state_root,
        },
    ))
}

/// One object request read under one database snapshot: the keys, plus one
/// holdings page of an owner. Both routes answer from it; the proven route
/// adds proofs at the same reader and root.
struct Lookup<'a> {
    reader:
        commonware_glue::stateful::db::ReadGuard<'a, UtxoDb<commonware_runtime::tokio::Context>>,
    cursor: OwnerCursor,
    keys: std::collections::BTreeSet<ObjectId>,
    page: Option<crate::owner_proof::OwnerPageProof>,
}

/// `Ok(None)` means there is no applied finalized state to answer from yet.
async fn lookup<'a>(
    databases: &'a UtxoReader<commonware_runtime::tokio::Context>,
    owner_index: &OwnerIndex,
    chain_indexer: &ChainIndexer<impl crate::indexer::ChainVerifier>,
    mut keys: std::collections::BTreeSet<ObjectId>,
    owner: Option<(SettlementKey, Option<[u8; 32]>)>,
    wanted: Option<Digest>,
) -> Result<Option<Lookup<'a>>, QueryError> {
    if owner_index.cursor().height == 0 {
        if wanted.is_some() {
            return Err(QueryError::StateUnavailable(
                "requested current-state snapshot is unavailable".into(),
            ));
        }
        return Ok(None);
    }
    let (reader, cursor) = coherent_reader(databases, owner_index, chain_indexer).await?;
    if wanted.is_some_and(|wanted| wanted != cursor.payload) {
        return Err(QueryError::StateUnavailable(
            "requested current-state snapshot is unavailable".into(),
        ));
    }
    let page = match owner {
        Some((owner, after)) => {
            let page = crate::execution::owner_tree::prove_stored_owner_page_after(
                &reader,
                owner,
                after,
                crate::owner_proof::OWNER_PAGE_LIMIT,
            )
            .await
            .map_err(|error| QueryError::StateUnavailable(format!("owner page: {error}")))?;
            keys.extend(
                page.holdings
                    .iter()
                    .map(|holding| ObjectId::from(holding.object_id)),
            );
            Some(page)
        }
        None => None,
    };
    if keys.len() > crate::proof_verify::MAX_CURRENT_KEYS {
        return Err(QueryError::InvalidTransaction(
            "owner page and object keys exceed 32".into(),
        ));
    }
    Ok(Some(Lookup {
        reader,
        cursor,
        keys,
        page,
    }))
}

impl Lookup<'_> {
    async fn objects(&self) -> Result<Vec<(ObjectId, Option<Object>)>, QueryError> {
        let mut objects = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            let object =
                self.reader.get(key).await.map_err(|error| {
                    QueryError::StateUnavailable(format!("object read: {error:?}"))
                })?;
            objects.push((*key, object));
        }
        Ok(objects)
    }

    /// The block the lookup was read at, and that block's timestamp.
    async fn snapshot(
        &self,
        chain_indexer: &ChainIndexer<impl crate::indexer::ChainVerifier>,
    ) -> Result<(LatestBlock, u64), QueryError> {
        let finalized = chain_indexer
            .get_finalized_block(FinalizedBlockQuery::Payload(self.cursor.payload))
            .await?
            .ok_or_else(|| QueryError::StateUnavailable("finalization is unavailable".into()))?;
        let timestamp = crate::block_view::FinalizedBlockView::decode(&finalized)
            .map_err(|error| QueryError::StateUnavailable(error.to_string()))?
            .timestamp();
        Ok((
            LatestBlock {
                height: self.cursor.height,
                payload: self.cursor.payload,
                state_root: self.reader.root(),
                finalization: finalized.snapshot.finalization,
            },
            timestamp,
        ))
    }
}

/// This node's own read: it executed the state, so the snapshot is verified
/// without a proof.
async fn read_objects(
    databases: &UtxoReader<commonware_runtime::tokio::Context>,
    owner_index: &OwnerIndex,
    chain_indexer: &ChainIndexer<impl crate::indexer::ChainVerifier>,
    network: NetworkId,
    keys: std::collections::BTreeSet<ObjectId>,
    owner: Option<(SettlementKey, Option<ObjectId>)>,
) -> Result<Option<Verified<ObjectSnapshot>>, QueryError> {
    let owner = owner.map(|(owner, after)| (owner, after.map(|key| key.0)));
    let Some(found) = lookup(databases, owner_index, chain_indexer, keys, owner, None).await?
    else {
        return Ok(None);
    };
    let (block, certified_at_ms) = found.snapshot(chain_indexer).await?;
    let snapshot = ObjectSnapshot::new(
        network,
        block,
        certified_at_ms,
        found
            .objects()
            .await?
            .into_iter()
            .filter_map(|(key, object)| object.map(|object| (key, object)))
            .collect(),
    );
    let Some(page) = found.page else {
        return Ok(Some(Verified::new(snapshot)));
    };
    let listed = page
        .holdings
        .iter()
        .map(|holding| ObjectId::from(holding.object_id))
        .collect();
    let snapshot = snapshot
        .with_holdings(listed, page.offset, page.summary().count)
        .map_err(|error| QueryError::StateUnavailable(format!("owner page: {error}")))?;
    Ok(Some(Verified::new(snapshot)))
}

/// Reads every object of one work channel under one database snapshot.
///
/// The reader is taken once and every object comes out of it, which is
/// the whole point: separate `get` calls would answer from up to as many
/// states, and the combinations that produces read as healthy channels
/// that never existed.
///
/// The queried funding coins come out of that same reader, not out of
/// the owner index and not out of a second call. A setup decision locks
/// a side's deposit on the premise that the other side's funding is still
/// live, and a coin read at any other state is a premise about a state
/// the decision is not being made at.
async fn work_channel_snapshot_at(
    databases: &UtxoReader<commonware_runtime::tokio::Context>,
    owner_index: &OwnerIndex,
    chain_indexer: &ChainIndexer<impl crate::indexer::ChainVerifier>,
    network: NetworkId,
    query: WorkChannelQuery,
) -> Result<Option<Verified<WorkChannelSnapshot>>, QueryError> {
    let keys = query
        .object_keys(network)
        .into_iter()
        .map(crate::domain::ObjectKey::id)
        .collect();
    let Some(snapshot) =
        read_objects(databases, owner_index, chain_indexer, network, keys, None).await?
    else {
        return Ok(None);
    };
    let snapshot = WorkChannelSnapshot::from_objects(network, query, snapshot.into_inner())?;
    Ok(Some(Verified::new(snapshot)))
}

impl<S: crate::indexer::ChainVerifier> FinalizedWorkView for LocalLightClient<S> {
    async fn work_channel_snapshot(
        &self,
        query: WorkChannelQuery,
    ) -> Result<Option<Verified<WorkChannelSnapshot>>, QueryError> {
        self.require_ready()?;
        // The registry slots are keyed by network, so a node whose
        // genesis names an id the kernel cannot carry cannot derive
        // them. Answering with slots derived from some other id would
        // be answering about a different chain's channel.
        let Some(network) = NetworkId::new(&self.consensus_info.network_id) else {
            return Err(QueryError::StateUnavailable(format!(
                "network id `{}` does not fit a kernel NetworkId",
                self.consensus_info.network_id
            )));
        };
        work_channel_snapshot_at(
            &self.databases,
            &self.owner_index,
            &self.chain_indexer,
            network,
            query,
        )
        .await
    }
}

impl<S: crate::indexer::ChainVerifier> LocalLightClient<S> {
    fn network(&self) -> Result<NetworkId, QueryError> {
        NetworkId::new(&self.consensus_info.network_id)
            .ok_or_else(|| QueryError::Remote("invalid chain network".into()))
    }

    /// The lookup a wire request names. `Ok(None)` before any applied state.
    async fn lookup_request(
        &self,
        request: hellas_rpc::pb::chain::GetObjectProofsRequest,
    ) -> Result<Option<Lookup<'_>>, QueryError> {
        self.require_ready()?;
        let keys = request
            .object_ids
            .into_iter()
            .map(|id| digest_from_proto(id, "object_id"))
            .collect::<Result<std::collections::BTreeSet<_>, QueryError>>()?;
        let owner = request.owner.map(owner_from_proto).transpose()?;
        let after = request
            .owner_after_key
            .map(|key| digest_from_proto(key, "owner cursor").map(|key| key.0))
            .transpose()?;
        if owner.is_none() && after.is_some() {
            return Err(QueryError::InvalidTransaction(
                "invalid owner page request".into(),
            ));
        }
        let wanted = request
            .payload
            .map(|payload| digest_from_proto(payload, "payload"))
            .transpose()?;
        lookup(
            &self.databases,
            &self.owner_index,
            &self.chain_indexer,
            keys,
            owner.map(|owner| (owner, after)),
            wanted,
        )
        .await
    }
}

impl<S: crate::indexer::ChainVerifier> LightClient for LocalLightClient<S> {
    async fn get_object_proofs(
        &self,
        request: hellas_rpc::pb::chain::GetObjectProofsRequest,
    ) -> Result<hellas_rpc::pb::chain::GetObjectProofsResponse, QueryError> {
        use commonware_codec::Encode as _;
        let Some(found) = self.lookup_request(request).await? else {
            return Ok(hellas_rpc::pb::chain::GetObjectProofsResponse::default());
        };
        let finalized = self
            .chain_indexer
            .get_finalized_block(FinalizedBlockQuery::Payload(found.cursor.payload))
            .await?
            .ok_or_else(|| {
                QueryError::StateUnavailable("applied finalized block is unavailable".into())
            })?;
        let mut proofs = Vec::with_capacity(found.keys.len());
        for key in found.keys {
            let (proof, object) = match found.reader.key_value_proof(&key).await {
                Ok((proof, value)) => (proof.encode().to_vec(), Some(value)),
                Err(commonware_storage::qmdb::Error::KeyNotFound) => {
                    let proof = found.reader.exclusion_proof(&key).await.map_err(|error| {
                        QueryError::StateUnavailable(format!("exclusion proof: {error:?}"))
                    })?;
                    (proof.encode().to_vec(), None)
                }
                Err(error) => {
                    return Err(QueryError::StateUnavailable(format!(
                        "inclusion proof: {error:?}"
                    )));
                }
            };
            proofs.push(hellas_rpc::pb::chain::ObjectProof {
                object_id: key.to_vec(),
                object: object.map(|value| value.encode().to_vec()),
                proof,
            });
        }
        Ok(hellas_rpc::pb::chain::GetObjectProofsResponse {
            block: Some(crate::server::finalized_block_to_proto(finalized)),
            proofs,
            owner_page: found
                .page
                .map(crate::owner_proof::OwnerPageProof::into_proto),
        })
    }

    async fn get_plain_objects(
        &self,
        request: hellas_rpc::pb::chain::GetObjectProofsRequest,
    ) -> Result<hellas_rpc::pb::chain::GetObjectsResponse, QueryError> {
        use commonware_codec::Encode as _;
        let Some(found) = self.lookup_request(request).await? else {
            return Ok(hellas_rpc::pb::chain::GetObjectsResponse::default());
        };
        let (snapshot, _) = found.snapshot(&self.chain_indexer).await?;
        Ok(hellas_rpc::pb::chain::GetObjectsResponse {
            snapshot: Some(crate::server::latest_block_to_proto(snapshot)),
            objects: found
                .objects()
                .await?
                .into_iter()
                .map(|(key, object)| hellas_rpc::pb::chain::ObjectEntry {
                    object_id: key.to_vec(),
                    object: object.map(|value| value.encode().to_vec()),
                })
                .collect(),
            owner_page: found.page.map(|page| hellas_rpc::pb::chain::OwnerPage {
                summary: Some(page.summary().into_proto()),
                offset: page.offset,
                holdings: page
                    .holdings
                    .iter()
                    .map(|holding| holding.object_id.to_vec())
                    .collect(),
            }),
        })
    }

    async fn get_objects(
        &self,
        keys: Vec<crate::domain::ObjectKey>,
    ) -> Result<Option<Verified<ObjectSnapshot>>, QueryError> {
        self.require_ready()?;
        read_objects(
            &self.databases,
            &self.owner_index,
            &self.chain_indexer,
            self.network()?,
            keys.into_iter().map(crate::domain::ObjectKey::id).collect(),
            None,
        )
        .await
    }

    async fn get_holdings(
        &self,
        owner: SettlementKey,
        after: Option<crate::domain::ObjectKey>,
    ) -> Result<Option<Verified<ObjectSnapshot>>, QueryError> {
        self.require_ready()?;
        read_objects(
            &self.databases,
            &self.owner_index,
            &self.chain_indexer,
            self.network()?,
            Default::default(),
            Some((owner, after.map(crate::domain::ObjectKey::id))),
        )
        .await
    }

    async fn get_finalization(&self, payload: Digest) -> Result<Option<Vec<u8>>, QueryError> {
        #[cfg(feature = "full-node")]
        if let Some(readiness) = &self.readiness {
            readiness.running()?;
        }
        self.chain_indexer.get_finalization(payload).await
    }

    async fn get_latest_block(&self) -> Result<Option<LatestBlock>, QueryError> {
        self.require_ready()?;
        self.chain_indexer.get_latest_block().await
    }

    async fn get_finalized_block(
        &self,
        query: FinalizedBlockQuery,
    ) -> Result<Option<FinalizedBlock>, QueryError> {
        #[cfg(feature = "full-node")]
        if let Some(readiness) = &self.readiness {
            readiness.running()?;
        }
        let block = self.chain_indexer.get_finalized_block(query).await?;
        #[cfg(feature = "full-node")]
        if block.is_none()
            && let FinalizedBlockQuery::Height(height) = query
            && let Some(history) = &self.history
        {
            if height > self.owner_index.cursor().height {
                return Err(QueryError::StateUnavailable(
                    "requested block is not locally executed".into(),
                ));
            }
            return history
                .fetch(FinalizedBlockQuery::Height(height))
                .await
                .map_err(|error| QueryError::StateUnavailable(error.to_string()))?
                .ok_or_else(|| {
                    QueryError::StateUnavailable(
                        "no peer retains the required finalized block".into(),
                    )
                })
                .map(Some);
        }
        Ok(block)
    }

    async fn get_applied_finalized_block(
        &self,
        query: FinalizedBlockQuery,
    ) -> Result<Option<FinalizedBlock>, QueryError> {
        self.require_ready()?;
        let (reader, cursor) =
            coherent_reader(&self.databases, &self.owner_index, &self.chain_indexer).await?;
        let selected = if matches!(query, FinalizedBlockQuery::Latest) {
            FinalizedBlockQuery::Payload(cursor.payload)
        } else {
            query
        };
        let Some(block) = self.chain_indexer.get_finalized_block(selected).await? else {
            return Ok(None);
        };
        let target = crate::HellasBlock::decode(commonware_codec::Copying(block.block.as_slice()))
            .map_err(|error| QueryError::StateUnavailable(format!("applied block: {error:?}")))?
            .sync_target();
        let bounds = reader.bounds();
        if block.snapshot.height > cursor.height || target.range.end() > bounds.end {
            return Err(QueryError::NotYetApplied);
        }
        if matches!(query, FinalizedBlockQuery::Latest)
            && (block.snapshot.state_root != reader.root() || target.range.end() != bounds.end)
        {
            return Err(QueryError::StateUnavailable(
                "applied checkpoint does not match committed state".into(),
            ));
        }
        Ok(Some(block))
    }

    fn submit_tx(
        &self,
        tx: Transaction,
    ) -> impl std::future::Future<Output = Result<SubmitTxOutcome, QueryError>> + Send {
        // Keep transport establishment and validator execution frames off the
        // caller's stack; setup and close drivers compose this future deeply.
        Box::pin(async move {
            if crate::light_client::canonical_submission_size(&tx)
                > crate::MAX_CANONICAL_TRANSACTION_BYTES
            {
                return Err(QueryError::InvalidTransaction(format!(
                    "canonical transaction exceeds {} bytes",
                    crate::MAX_CANONICAL_TRANSACTION_BYTES,
                )));
            }
            match &self.ingress {
                #[cfg(feature = "validator")]
                TransactionIngress::Mempool(_) => {
                    if let Some((action, slot)) = tx.channel_move() {
                        self.submit_channel_move(action.clone(), slot).await
                    } else {
                        Ok(self.submit_general(tx).await)
                    }
                }
                #[cfg(feature = "full-node")]
                TransactionIngress::Validators { addresses, runtime } => {
                    use commonware_runtime::Clock as _;
                    let mut error = QueryError::Connect("no validator seed is reachable".into());
                    for address in addresses.iter() {
                        let forward = crate::client::forward_submission(address, tx.clone());
                        let result = tokio::select! {
                            result = forward => Some(result),
                            () = runtime.context().sleep(std::time::Duration::from_secs(5)) => None,
                        };
                        match result {
                            Some(Ok(outcome)) => return Ok(outcome),
                            Some(Err(failure)) => error = failure,
                            None => {}
                        }
                    }
                    Err(error)
                }
            }
        })
    }

    async fn get_validators(&self) -> Result<Vec<String>, QueryError> {
        Ok(self.consensus_info.validators.clone())
    }

    async fn get_consensus_info(&self) -> Result<ConsensusInfo, QueryError> {
        Ok(self.consensus_info.clone())
    }
}

#[cfg(all(test, feature = "validator"))]
mod tests;
