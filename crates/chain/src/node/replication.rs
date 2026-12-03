//! ChainSync is a transport adapter for Commonware's resolver and marshal feed.
use super::*;
use crate::execution::store::UtxoDatabase;
use bytes::Bytes;
use commonware_codec::Decode;
use commonware_consensus::marshal::resolver::handler;
use commonware_resolver::opaque;
use commonware_storage::{mmr, qmdb::sync::resolver as state};
use commonware_utils::channel::oneshot;
use futures_util::{StreamExt, stream::FuturesUnordered};
use hellas_rpc::{
    pb::{chain as pb, swarm},
    services::{
        chain_sync::{ChainSync, ChainSyncClientImpl, GetFinalizedBlock, GetOperations},
        node::{Node, NodeClientImpl},
    },
};
use hellas_wire::peers::{
    DiscoverySource, PeerDirectory, PeerDirectoryConfig, PeerId, PeerManager, RpcObservation,
    ServiceAlias, TransportSecurity,
};
use hellas_wire::{ServiceMarker, iroh::IrohTransport};
use rand::seq::SliceRandom;
use std::{collections::BTreeMap, sync::Mutex as StdMutex, time::Duration};

pub(crate) const TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const MAX_RETRY_DELAY_MS: u64 = 30_000;
pub(super) const MAX_PEERS: usize = 64;
type Client = Arc<ChainSyncClientImpl<IrohTransport>>;

/// Remote finality seen since this node started. Local submissions and
/// recovered archive state never advance it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SourceStatus {
    /// Highest certified height proved by a remote response.
    pub highest_finalized: Option<u64>,
    /// Subscriptions waiting for their next message after a verified block.
    /// The wait ends with that message, an error or the idle timeout
    /// (STREAM_IDLE_TIMEOUT), so each counted source answered within it.
    /// A feed whose block is still being admitted locally is not counted.
    pub recent_sources: u32,
}

#[derive(Default)]
pub(super) struct Sources {
    status: StdMutex<SourceStatus>,
}

impl Sources {
    #[cfg(feature = "indexer-api")]
    pub(super) fn status(&self) -> SourceStatus {
        *self.status.lock().unwrap()
    }

    pub(super) fn observe(&self, height: u64) {
        let mut status = self.status.lock().unwrap();
        status.highest_finalized = status.highest_finalized.max(Some(height));
    }

    fn answered(&self) -> Answered<'_> {
        self.status.lock().unwrap().recent_sources += 1;
        Answered(self)
    }
}

struct Answered<'a>(&'a Sources);

impl Drop for Answered<'_> {
    fn drop(&mut self) {
        self.0.status.lock().unwrap().recent_sources -= 1;
    }
}

#[derive(Clone)]
pub(crate) struct Network {
    pub endpoint: iroh::Endpoint,
    pub directory: PeerDirectory,
    hints: Arc<StdMutex<BTreeMap<iroh::EndpointId, iroh::EndpointAddr>>>,
    clients: Arc<StdMutex<BTreeMap<iroh::EndpointId, Arc<tokio::sync::OnceCell<Client>>>>>,
    pub trust: Trust,
    pub(super) sources: Arc<Sources>,
    database: Arc<std::sync::OnceLock<UtxoDatabase<runtime::Context>>>,
    /// Clones leave the node thread inside read handles, so the context is
    /// held where its last drop cannot happen inside an async task.
    pub(super) runtime: Arc<RuntimeGuard>,
}
impl Network {
    pub fn new(endpoint: iroh::Endpoint, trust: Trust, context: runtime::Context) -> Self {
        let directory = PeerDirectory::with_config(
            peer(endpoint.id()),
            PeerDirectoryConfig {
                registry: hellas_wire::peers::PeerRegistryConfig {
                    max_peers: 128,
                    bucket_capacity: 64.0,
                    bucket_refill_per_sec: 32.0,
                    ..Default::default()
                },
                service_aliases: vec![ServiceAlias::new(ChainSync::ALPN, ChainSync::NAME)],
                ..Default::default()
            },
        );
        Self {
            endpoint,
            directory,
            trust,
            sources: Arc::default(),
            hints: Default::default(),
            clients: Default::default(),
            database: Default::default(),
            runtime: Arc::new(RuntimeGuard(Some(context))),
        }
    }
    pub fn manager(&self) -> PeerManager {
        self.directory.manager()
    }
    pub fn add(&self, address: iroh::EndpointAddr) {
        if address.id == self.endpoint.id() || self.manager().is_blocked(peer(address.id)) {
            return;
        }
        let mut hints = self.hints.lock().unwrap();
        if hints.len() < MAX_PEERS {
            hints.entry(address.id).or_insert(address);
        }
    }
    pub fn seed(&self, address: iroh::EndpointAddr) {
        let id = peer(address.id);
        self.add(address);
        let _ = self.manager().observe_discovered_service::<ChainSync>(
            id,
            DiscoverySource::Manual,
            TransportSecurity::Untrusted,
        );
    }
    pub fn ids(&self) -> Vec<iroh::EndpointId> {
        self.directory
            .known_peers(peer(self.endpoint.id()), ChainSync::ALPN, MAX_PEERS)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|p| iroh::EndpointId::from_bytes(p.as_bytes()).ok())
            .collect()
    }
    /// Discovered ChainSync peers first, then hints discovery has not reached.
    /// Verification, not discovery, makes an answer safe.
    fn candidates(&self) -> Vec<iroh::EndpointId> {
        let known = self.ids();
        let hints = self.hints.lock().unwrap();
        let unreached = hints.keys().filter(|id| !known.contains(id));
        let mut ids: Vec<_> = known.iter().chain(unreached).copied().collect();
        ids.shuffle(&mut rand::rng());
        ids.sort_by_key(|id| !known.contains(id));
        ids
    }
    pub fn block(&self, id: iroh::EndpointId) {
        let _ = self
            .manager()
            .block_peer(peer(id), Duration::from_secs(300));
        self.clients.lock().unwrap().remove(&id);
    }
    pub async fn discover(&self, address: iroh::EndpointAddr) {
        if self.manager().is_blocked(peer(address.id)) {
            return;
        }
        let discovery = async {
            let connection = self
                .endpoint
                .connect(address.clone(), Node::ALPN.as_bytes())
                .await?;
            let client = NodeClientImpl::new(IrohTransport::new(connection.clone()));
            let result = async {
                let info = client.get_node_info(swarm::GetNodeInfoRequest {}).await?;
                if info.node_id != address.id.to_string() {
                    self.block(address.id);
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(());
                }
                if !info.service_alpns.iter().any(|a| a == ChainSync::ALPN) {
                    return Ok(());
                }
                self.add(address.clone());
                let _ = self.manager().observe_discovered_service::<ChainSync>(
                    peer(address.id),
                    DiscoverySource::Transport("iroh"),
                    TransportSecurity::Authenticated,
                );
                let found = client
                    .get_known_peers(swarm::GetKnownPeersRequest {
                        service_alpn: ChainSync::ALPN.into(),
                    })
                    .await?;
                for bytes in found.peer_ids.into_iter().take(MAX_PEERS) {
                    if let Ok(raw) = <[u8; 32]>::try_from(bytes)
                        && let Ok(id) = iroh::EndpointId::from_bytes(&raw)
                    {
                        self.add(id.into());
                    }
                }
                Ok(())
            }
            .await;
            connection.close(0u32.into(), b"discovery complete");
            result
        };
        tokio::select! {
            _ = discovery => {}
            () = self.runtime.context().sleep(TIMEOUT) => {}
        }
    }
    pub async fn client(&self, id: iroh::EndpointId) -> Result<Client, Error> {
        if self.manager().is_blocked(peer(id)) {
            return Err(invalid("peer is quarantined"));
        }
        let cell = {
            let mut clients = self.clients.lock().unwrap();
            if clients.len() >= MAX_PEERS + 8 && !clients.contains_key(&id) {
                let idle = clients
                    .iter()
                    .find(|(_, cell)| {
                        Arc::strong_count(cell) == 1
                            && cell
                                .get()
                                .is_none_or(|client| Arc::strong_count(client) == 1)
                    })
                    .map(|(id, _)| *id);
                let Some(idle) = idle else {
                    return Err(storage("chain connections busy"));
                };
                clients.remove(&idle);
            }
            clients.entry(id).or_default().clone()
        };
        let address = self
            .hints
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .unwrap_or_else(|| id.into());
        cell.get_or_try_init(|| async {
            let connection = tokio::select! {
                connection = self.endpoint.connect(address, ChainSync::ALPN.as_bytes()) => connection.map_err(storage)?,
                () = self.runtime.context().sleep(TIMEOUT) => return Err(storage(commonware_runtime::Error::Timeout)),
            };
            Ok(Arc::new(ChainSyncClientImpl::new(IrohTransport::new(
                connection,
            ))))
        })
        .await
        .cloned()
    }
    pub async fn fetch(&self, query: FinalizedBlockQuery) -> Result<Option<FinalizedBlock>, Error> {
        for id in self.candidates() {
            // Only the peer actually queried spends a token. Admission waits
            // happen before the RPC deadline and do not reach resolver retries.
            let mut permit = self
                .manager()
                .acquire_method_wait::<GetFinalizedBlock>(
                    peer(id),
                    RpcObservation::authenticated_transport("iroh"),
                )
                .await
                .map_err(|error| storage(format!("ChainSync admission: {error}")))?;
            let request = async {
                let client = self.client(id).await?;
                let response = client
                    .get_finalized_block(crate::client::finalized_block_query_to_proto(query))
                    .await
                    .map_err(QueryError::from)?;
                let Some(wire) = response.block else {
                    return Ok(None);
                };
                let block = crate::client::finalized_block_from_proto(wire).map_err(invalid)?;
                let (_, proof) = self.trust.verify(&block)?;
                if match query {
                    FinalizedBlockQuery::Height(h) => h != block.snapshot.height,
                    FinalizedBlockQuery::Payload(d) => d != block.snapshot.payload,
                    FinalizedBlockQuery::Latest => false,
                } {
                    return Err(invalid("peer answered another block query"));
                }
                if query == FinalizedBlockQuery::Latest {
                    self.sources.observe(
                        proof
                            .certified_height(block.snapshot.height)
                            .map_err(invalid)?,
                    );
                }
                Ok::<_, Error>(Some(block))
            };
            let result = tokio::select! {
                result = request => Ok(result),
                () = self.runtime.context().sleep(TIMEOUT) => Err(commonware_runtime::Error::Timeout),
            };
            match result {
                Ok(Ok(block)) => {
                    permit.finish_ok();
                    if block.is_some() {
                        return Ok(block);
                    }
                }
                Ok(Err(error @ Error::InvalidBlock(_))) => {
                    permit.finish_err(error.to_string());
                    self.block(id);
                }
                error => {
                    permit.finish_err(format!("{error:?}"));
                    self.clients.lock().unwrap().remove(&id);
                }
            }
        }
        Ok(None)
    }
    /// Background discovery. Registry capability observations select feeders.
    pub async fn discover_periodically(&self) {
        loop {
            let addresses: Vec<_> = self.hints.lock().unwrap().values().cloned().collect();
            futures_util::stream::iter(addresses)
                .for_each_concurrent(8, |address| self.discover(address))
                .await;
            self.runtime.context().sleep(Duration::from_secs(10)).await;
        }
    }
    pub(super) async fn feed(&self, input: super::input::FinalizedInput) {
        let mut tasks = FuturesUnordered::new();
        let mut running = std::collections::BTreeSet::new();
        // Registry writes wake this loop. A peer whose quarantine expired
        // returns with its next discovery observation.
        let mut changes = self.manager().subscribe();
        loop {
            changes.mark_unchanged();
            for id in self.ids() {
                if running.len() >= MAX_PEERS {
                    break;
                }
                if running.insert(id) {
                    let (network, input) = (self.clone(), input.clone());
                    tasks.push(async move {
                        network.feed_peer(id, input).await;
                        id
                    });
                }
            }
            tokio::select! {
                // The directory owns the sender, so the channel stays open.
                _ = changes.changed() => {}
                Some(id) = tasks.next(), if !tasks.is_empty() => { running.remove(&id); }
            }
        }
    }
    async fn feed_peer(&self, id: iroh::EndpointId, input: super::input::FinalizedInput) {
        let mut failures = 0u32;
        while self.ids().contains(&id) {
            let result: Result<(), Error> = async {
                let client = self.client(id).await?;
                let events = tokio::select! {
                    events = client.subscribe_finalized(pb::GetLatestBlockRequest {}) => events.map_err(QueryError::from)?,
                    () = self.runtime.context().sleep(TIMEOUT) => return Err(storage(commonware_runtime::Error::Timeout)),
                };
                self.receive_feed(id, &input, events, &mut failures).await
            }
            .await;
            if matches!(result, Err(Error::InvalidBlock(_))) {
                self.block(id);
                return;
            }
            self.clients.lock().unwrap().remove(&id);
            failures = failures.saturating_add(1);
            self.runtime.context().sleep(retry_delay(failures)).await;
        }
    }
    /// Reads one subscription until it fails. While the feed waits for its
    /// next message after a verified block, it counts as a recent source.
    pub(super) async fn receive_feed(
        &self,
        id: iroh::EndpointId,
        input: &super::input::FinalizedInput,
        mut events: impl futures_util::Stream<
            Item = Result<pb::GetFinalizedBlockResponse, hellas_wire::WireStatus>,
        > + Unpin,
        failures: &mut u32,
    ) -> Result<(), Error> {
        let context = self.runtime.context();
        let mut answered = false;
        loop {
            let response = {
                let _recent = answered.then(|| self.sources.answered());
                tokio::select! {
                    response = events.next() => response,
                    () = context.sleep(STREAM_IDLE_TIMEOUT) => return Err(storage(commonware_runtime::Error::Timeout)),
                }
            }
            .ok_or(QueryError::ChannelClosed)?
            .map_err(QueryError::from)?;
            answered = false;
            let Some(wire) = response.block else {
                continue;
            };
            let block = crate::client::finalized_block_from_proto(wire).map_err(invalid)?;
            if self.manager().is_blocked(peer(id)) {
                return Err(invalid("peer quarantined"));
            }
            input.accept(&block, Some(&self.sources)).await?;
            answered = true;
            *failures = 0;
        }
    }
}
pub(super) fn peer(id: iroh::EndpointId) -> PeerId {
    PeerId::from_bytes(*id.as_bytes())
}
fn retry_delay(attempt: u32) -> Duration {
    let cap = 250u64
        .saturating_mul(1u64 << attempt.min(7))
        .min(MAX_RETRY_DELAY_MS);
    Duration::from_millis(cap / 2 + rand::random::<u64>() % (cap / 2 + 1))
}
#[derive(Clone)]
pub(super) struct ArchiveFetcher {
    pub network: Network,
    pub archive: ChainIndexer,
}
impl opaque::Fetcher for ArchiveFetcher {
    type Key = handler::Key<Digest>;
    type Value = Bytes;
    async fn fetch(&self, key: Self::Key) -> Option<Bytes> {
        let query = match key {
            handler::Key::Block(digest) => FinalizedBlockQuery::Payload(digest),
            handler::Key::Finalized { height } => FinalizedBlockQuery::Height(height.get()),
            handler::Key::Notarized { .. } => return None,
        };
        let block = match self.network.fetch(query).await {
            Ok(block) => block?,
            Err(error) => {
                tracing::error!(%error, "ChainSync local admission failed");
                return None;
            }
        };
        let decoded = HellasBlock::decode(block.block.as_slice()).ok()?;
        let proof =
            crate::finality_proof::FinalityProof::decode(&block.snapshot.finalization).ok()?;
        match key {
            handler::Key::Block(_) => {
                self.archive
                    .accept_verified_proof(decoded.clone(), proof)
                    .await
                    .ok()?;
                Some(decoded.encode())
            }
            handler::Key::Finalized { .. } => {
                if !proof.descendants.is_empty() {
                    return None;
                }
                Some((proof.certificate, decoded).encode())
            }
            handler::Key::Notarized { .. } => None,
        }
    }
}

type Operation = commonware_storage::qmdb::any::ordered::fixed::Operation<
    mmr::Family,
    Digest,
    crate::domain::Object,
>;
impl commonware_glue::stateful::db::AttachableResolver<crate::UtxoDb<runtime::Context>>
    for Network
{
    async fn attach_database(&self, db: UtxoDatabase<runtime::Context>) {
        let _ = self.database.set(db);
    }
}
impl state::Resolver for Network {
    type Family = mmr::Family;
    type Digest = Digest;
    type Op = Operation;
    type Error = Error;
    async fn get_operations(
        &self,
        count: mmr::Location,
        start: mmr::Location,
        max: NonZeroU64,
        pins: bool,
        cancel: oneshot::Receiver<()>,
    ) -> Result<state::FetchResult<mmr::Family, Operation, Digest>, Error> {
        let fetch = async {
            let mut attempt = 0u32;
            loop {
                let mut pending = FuturesUnordered::new();
                for id in self.candidates().into_iter().take(8) {
                    pending.push(async move {
                        let mut permit = self
                            .manager()
                            .acquire_method::<GetOperations>(
                                peer(id),
                                RpcObservation::authenticated_transport("iroh"),
                            )
                            .ok()?;
                        let request = async {
                            self.client(id)
                                .await?
                                .get_operations(pb::GetOperationsRequest {
                                    op_count: *count,
                                    start: *start,
                                    max_ops: max.get().min(64),
                                    include_pinned_nodes: pins,
                                })
                                .await
                                .map_err(|e| Error::Query(e.into()))
                        };
                        let result = tokio::select! {
                            result = request => Ok(result),
                            () = self.runtime.context().sleep(TIMEOUT) => Err(commonware_runtime::Error::Timeout),
                        };
                        match result {
                            Ok(Ok(response)) => Some((id, response, permit)),
                            _ => {
                                permit.finish_err("state request failed");
                                self.clients.lock().unwrap().remove(&id);
                                None
                            }
                        }
                    });
                }
                while let Some(response) = pending.next().await {
                    let Some((id, response, mut permit)) = response else {
                        continue;
                    };
                    let decode = || {
                        if response.operations.len() > 64 || response.pinned_nodes.len() > 64 {
                            return Err(invalid("oversized state proof"));
                        }
                        let proof = commonware_storage::merkle::Proof::decode_cfg(
                            response.proof.as_slice(),
                            &128,
                        )
                        .map_err(invalid)?;
                        let operations = response
                            .operations
                            .iter()
                            .map(|v| Operation::decode(v.as_slice()).map_err(invalid))
                            .collect::<Result<_, _>>()?;
                        let pinned_nodes = if pins {
                            Some(
                                response
                                    .pinned_nodes
                                    .iter()
                                    .map(|v| Digest::decode(v.as_slice()).map_err(invalid))
                                    .collect::<Result<_, _>>()?,
                            )
                        } else {
                            None
                        };
                        Ok::<_, Error>((proof, operations, pinned_nodes))
                    };
                    let (proof, operations, pinned_nodes) = match decode() {
                        Ok(v) => v,
                        Err(error) => {
                            permit.finish_err(error.to_string());
                            self.block(id);
                            continue;
                        }
                    };
                    let (callback, outcome) = oneshot::channel();
                    let manager = self.manager();
                    let clients = self.clients.clone();
                    tokio::spawn(async move {
                        match outcome.await {
                            Ok(true) => permit.finish_ok(),
                            Ok(false) => {
                                permit.finish_err("invalid state proof");
                                let _ = manager.block_peer(peer(id), Duration::from_secs(300));
                                clients.lock().unwrap().remove(&id);
                            }
                            Err(_) => {}
                        }
                    });
                    return Ok(state::FetchResult::with_callback(
                        proof,
                        operations,
                        pinned_nodes,
                        callback,
                    ));
                }
                // QMDB treats resolver errors as fatal. An unavailable peer set
                // is transient, so retry here until the engine cancels this range.
                attempt = attempt.saturating_add(1);
                self.runtime.context().sleep(retry_delay(attempt)).await;
            }
        };
        tokio::select! { result = fetch => result, _ = cancel => Err(storage("state request cancelled")) }
    }
}
impl Network {
    pub async fn operations(
        &self,
        request: pb::GetOperationsRequest,
    ) -> Result<pb::GetOperationsResponse, hellas_wire::WireStatus> {
        let Some(max) = NonZeroU64::new(request.max_ops).filter(|v| v.get() <= 64) else {
            return Err(hellas_wire::WireStatus::new(
                hellas_wire::WireCode::InvalidArgument,
                "operation count must be 1..=64",
            ));
        };
        let count = mmr::Location::new(request.op_count);
        let start = mmr::Location::new(request.start);
        if !count.is_valid() || !start.is_valid_index() || start >= count {
            return Err(hellas_wire::WireStatus::new(
                hellas_wire::WireCode::InvalidArgument,
                "invalid operation range",
            ));
        }
        let db = self.database.get().ok_or_else(|| {
            hellas_wire::WireStatus::new(hellas_wire::WireCode::Unavailable, "state is catching up")
        })?;
        let (_cancel, cancelled) = oneshot::channel();
        let result = state::Resolver::get_operations(
            db,
            count,
            start,
            max,
            request.include_pinned_nodes,
            cancelled,
        )
        .await
        .map_err(|e| {
            hellas_wire::WireStatus::new(hellas_wire::WireCode::Unavailable, e.to_string())
        })?;
        Ok(pb::GetOperationsResponse {
            proof: result.proof.encode().to_vec(),
            operations: result
                .operations
                .iter()
                .map(|v| v.encode().to_vec())
                .collect(),
            pinned_nodes: result
                .pinned_nodes
                .unwrap_or_default()
                .iter()
                .map(|v| v.encode().to_vec())
                .collect(),
        })
    }
}
