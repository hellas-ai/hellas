use super::replication::{MAX_PEERS, Network, TIMEOUT as RPC_TIMEOUT, peer};
use super::*;
use crate::execution::pipeline::Snapshot;
use commonware_runtime::Runner as _;
use futures_util::StreamExt as _;
use hellas_rpc::call::ResponseStream;
use hellas_rpc::{
    pb::{chain as pb, swarm},
    services::{
        chain_sync::{ChainSync, ChainSyncHandler, ChainSyncServer},
        node::{Node, NodeHandler, NodeServer},
    },
};
use hellas_wire::peers::PeerManager;
use hellas_wire::{Dispatcher, ServiceMarker, StreamTransport, WireStatus, iroh::IrohTransport};
use iroh::endpoint::presets;
use std::{sync::Mutex as StdMutex, time::Duration};
use tokio::sync::oneshot;

#[derive(Clone)]
pub struct FullNode(pub(super) Arc<Lease>);
pub(super) struct Lease {
    pub(super) core: Arc<Core>,
    pub(super) manager: PeerManager,
    config: Config,
    pub(super) network: Network,
    endpoint: iroh::Endpoint,
    thread: StdMutex<Option<std::thread::JoinHandle<()>>>,
}
struct HaltOnExit(Arc<Readiness>);
impl Drop for HaltOnExit {
    fn drop(&mut self) {
        self.0.halt("chain thread exited");
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.core.readiness.halt("chain node lease dropped");
    }
}
impl FullNode {
    /// Starts one execution store and one peer sync loop. Clones share both.
    pub async fn start(config: Config) -> Result<Self, Error> {
        Self::start_inner(config, Indexing::Off, presets::N0).await
    }
    #[cfg(feature = "indexer-api")]
    pub(crate) async fn start_indexed(config: Config, partition: String) -> Result<Self, Error> {
        Self::start_inner(config, Indexing::On { partition }, presets::N0).await
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "validator"))]
    pub(crate) async fn start_local(config: Config) -> Result<Self, Error> {
        Self::start_inner(config, Indexing::Off, presets::Minimal).await
    }
    async fn start_inner(
        config: Config,
        indexing: Indexing,
        preset: impl presets::Preset + Send + 'static,
    ) -> Result<Self, Error> {
        config.info()?;
        // Fail fast before Commonware waits for the storage directory lock.
        let lock =
            crate::execution::pipeline::lock(&indexing.storage(&config.chain)).map_err(storage)?;
        let (started, ready) = oneshot::channel();
        let stopped = CancellationToken::new();
        let starting = stopped.clone().drop_guard();
        let retained_config = config.clone();
        let thread = std::thread::Builder::new()
            .name("hellas-chain".into())
            .spawn(move || {
                let runtime = crate::chain_dir::runtime_config(&indexing.storage(&config.chain));
                runtime::Runner::new(runtime).start(move |context| async move {
                    let mut serving = tokio::task::JoinSet::new();
                    let bound = iroh::Endpoint::builder(preset)
                        .alpns(vec![ChainSync::ALPN.as_bytes().to_vec(), Node::ALPN.as_bytes().to_vec()])
                        .bind().await.map_err(storage);
                    let endpoint = match bound {
                        Ok(endpoint) => endpoint,
                        Err(error) => {
                            let _ = context.child("shutdown").stop(0, Some(RPC_TIMEOUT)).await;
                            let _ = started.send(Err(error)); return;
                        }
                    };
                    let opened = async {
                        let trust = match &indexing {
                            Indexing::Off => Trust::Genesis(Arc::new(ConsensusVerifier::new(&config.info()?, crate::genesis_digest(config.genesis())).map_err(invalid)?)),
                            #[cfg(feature = "indexer-api")]
                            Indexing::On { .. } => {
                                let profile: &hellas_genesis::ChainProfile = &config.chain;
                                Trust::Schedule(crate::indexer::trusted_epochs::TrustedEpochs::with_genesis(profile.trust().clone(), profile.genesis_json().as_bytes()).map_err(invalid)?)
                            }
                        };
                        let network = Network::new(endpoint.clone(), trust, context.child("network"));
                        for address in &config.peers { network.seed(address.clone()); }
                        for validator in &config.genesis().validators {
                            if let Ok(raw) = hex::decode(&validator.public_key)
                                && let Ok(raw) = <[u8; 32]>::try_from(raw.as_slice())
                                && let Ok(id) = iroh::EndpointId::from_bytes(&raw) { network.add(id.into()); }
                        }
                        let discovery = network.clone();
                        serving.spawn(async move { discovery.discover_periodically().await });
                        let core = Core::open(context.child("node"), &config, indexing, lock, &network, &stopped).await?;
                        Ok::<_, Error>((core, network))
                    };
                    let result = opened.await;
                    let (core, network) = match result {
                        Ok(value) => value,
                        Err(error) => {
                            serving.shutdown().await;
                            endpoint.close().await;
                            let _ = context.child("shutdown").stop(0, Some(RPC_TIMEOUT)).await;
                            let _ = started.send(Err(error)); return;
                        }
                    };
                    let _halt = HaltOnExit(core.readiness.clone());
                    let _ = started.send(Ok((core.clone(), network.clone())));
                    let mut tasks = std::mem::take(&mut *core.tasks.lock().unwrap());
                    serving.spawn(serve(SyncService::new(&core, network.clone()), network.clone()));
                    let done = futures_util::future::select_all(tasks.0.iter_mut());
                    let reason = tokio::select! {
                        _ = stopped.cancelled() => "chain node shutdown",
                        result = done => { tracing::error!(result = ?result.0, "chain execution stopped"); "chain execution stopped" },
                        _ = serving.join_next() => "chain serving stopped",
                    };
                    core.readiness.halt(reason);
                    serving.shutdown().await;
                    tasks.stop(&context).await;
                    network.endpoint.close().await;
                });
            })
            .map_err(storage)?;
        let (core, network) = ready
            .await
            .map_err(|_| storage("chain startup task stopped"))??;
        let node = Self(Arc::new(Lease {
            core,
            manager: network.manager(),
            endpoint: network.endpoint.clone(),
            network,
            config: retained_config,
            thread: StdMutex::new(Some(thread)),
        }));
        starting.disarm();
        Ok(node)
    }
    #[cfg(feature = "indexer-api")]
    pub(crate) fn publication(&self) -> Option<crate::edge_index::Publication> {
        self.0.core.publication.clone()
    }
    #[cfg(feature = "indexer-api")]
    pub(crate) fn executed_cursor(&self) -> crate::owner_index::OwnerCursor {
        self.0.core.client.executed_cursor()
    }
    #[cfg(feature = "indexer-api")]
    pub(crate) async fn owner_proof(
        &self,
        owner: SettlementKey,
        offset: u64,
        limit: u32,
        payload: Option<&str>,
    ) -> Result<
        Option<crate::proof_verify::VerifiedAddress>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        self.0.core.readiness.running()?;
        self.0
            .core
            .publication
            .as_ref()
            .ok_or_else(|| storage("node has no read index"))?
            .owner_proof(&self.0.core.database, owner, offset, limit, payload)
            .await
    }
    pub fn config(&self) -> &Config {
        &self.0.config
    }

    pub fn genesis_payload(&self) -> crate::domain::Digest {
        self.0.core.genesis_payload
    }
    pub fn peer_registry(
        &self,
    ) -> Result<hellas_wire::peers::PeerRegistry, hellas_wire::peers::PeerManagerError> {
        self.0.manager.snapshot()
    }
    pub fn peer_ids(&self) -> Vec<iroh::EndpointId> {
        self.0.network.ids()
    }
    pub async fn shutdown(self) -> Result<(), Error> {
        self.0.core.readiness.halt("chain node shutdown");
        let thread = self
            .0
            .thread
            .lock()
            .expect("chain thread lock poisoned")
            .take();
        if let Some(thread) = thread {
            tokio::task::spawn_blocking(move || thread.join())
                .await
                .map_err(storage)?
                .map_err(|_| storage("chain thread panicked"))?;
        }
        Ok(())
    }
    pub fn view(&self) -> Result<ChainView, QueryError> {
        self.0.core.readiness.check()?;
        Ok(self.read_view())
    }
    fn read_view(&self) -> ChainView {
        let client = self.0.core.client.clone();
        ChainView(client.retain_node(self.0.network.clone()))
    }

    pub fn endpoint_addr(&self) -> iroh::EndpointAddr {
        self.0.endpoint.addr()
    }
    /// Verify certified history against this node's configured trust and enqueue it
    /// for execution. Acceptance is not publication: observe `finalized` and use
    /// `view` for reads. Missing ancestry is fetched through the configured peers.
    pub async fn accept_finalized(&self, block: &FinalizedBlock) -> Result<(), Error> {
        self.0.core.input.accept(block, None).await
    }

    /// Verified remote finality and live ChainSync subscription activity.
    #[cfg(feature = "indexer-api")]
    pub(crate) fn source_status(&self) -> SourceStatus {
        self.0.network.sources.status()
    }

    /// Snapshot of execution readiness. Retained read handles still recheck it.
    pub fn status(&self) -> NodeState {
        self.0.core.readiness.status()
    }

    /// Published execution state; `executed_height()` is the finalized height.
    /// Observation and halt transitions also wake subscribers.
    pub fn finalized(&self) -> watch::Receiver<NodeState> {
        self.0.core.readiness.state.subscribe()
    }
    /// A process hosting this node must stop serving when execution stops.
    pub async fn wait_stopped(&self) -> Error {
        let _ = self
            .finalized()
            .wait_for(|state| matches!(state, NodeState::Halted { .. }))
            .await;
        self.0.core.readiness.stopped_error()
    }
    pub async fn wait_ready(&self) -> Result<ChainView, QueryError> {
        self.finalized()
            .wait_for(|state| !matches!(state, NodeState::CatchingUp { .. }))
            .await
            .map_err(|_| QueryError::ChannelClosed)?
            .check()?;
        Ok(self.read_view())
    }
}

#[derive(Clone)]
struct SyncService<S: crate::indexer::ChainVerifier = crate::consensus::Verifier> {
    snapshots: Arc<dyn Fn() -> Option<Snapshot> + Send + Sync>,
    indexer: ChainIndexer<S>,
    progress: watch::Receiver<NodeState>,
    network: Network,
}
impl SyncService {
    fn new(core: &Core, network: Network) -> Self {
        Self {
            snapshots: {
                let snapshots = core.snapshots.clone();
                Arc::new(move || snapshots.latest())
            },
            indexer: core.indexer.clone(),
            progress: core.readiness.state.subscribe(),
            network,
        }
    }
}
#[allow(refining_impl_trait)]
impl<S: crate::indexer::ChainVerifier> ChainSyncHandler for SyncService<S> {
    async fn get_latest_block(
        &self,
        _: pb::GetLatestBlockRequest,
    ) -> Result<pb::GetFinalizedBlockResponse, WireStatus> {
        self.get_finalized_block(pb::GetFinalizedBlockRequest { query: None })
            .await
    }
    async fn get_finalized_block(
        &self,
        request: pb::GetFinalizedBlockRequest,
    ) -> Result<pb::GetFinalizedBlockResponse, WireStatus> {
        self.progress.borrow().running()?;
        crate::server::read_finalized_block(request, |query| {
            self.indexer.get_finalized_block(query)
        })
        .await
    }
    async fn get_finalization(
        &self,
        request: pb::GetFinalizationRequest,
    ) -> Result<pb::GetFinalizationResponse, WireStatus> {
        crate::server::read_finalization(request, |payload| self.indexer.get_finalization(payload))
            .await
    }
    async fn get_operations(
        &self,
        request: pb::GetOperationsRequest,
    ) -> Result<pb::GetOperationsResponse, WireStatus> {
        replication::operations((self.snapshots)(), request).await
    }
    async fn subscribe_finalized(
        &self,
        _: pb::GetLatestBlockRequest,
    ) -> Result<ResponseStream<pb::GetFinalizedBlockResponse>, WireStatus> {
        let source = self.clone();
        let stream = futures_util::stream::unfold(
            (source.progress.clone(), source),
            |(mut progress, source)| async move {
                let wake = tokio::select! {
                    changed = progress.changed() => Some(changed),
                    () = source.network.runtime.context().sleep(Duration::from_secs(5)) => None,
                };
                match wake {
                    Some(Ok(())) | None => {
                        let response = source.get_latest_block(pb::GetLatestBlockRequest {}).await;
                        Some((response, (progress, source)))
                    }
                    Some(Err(_)) => None,
                }
            },
        );
        let initial = self.get_latest_block(pb::GetLatestBlockRequest {}).await;
        Ok(ResponseStream::new(
            futures_util::stream::once(async move { initial }).chain(stream),
        ))
    }
}

// Tests read a node through the public ChainSync subset; the lease lives for the whole call.
#[cfg(test)]
#[allow(refining_impl_trait)]
impl ChainSyncHandler for FullNode {
    async fn get_latest_block(
        &self,
        request: pb::GetLatestBlockRequest,
    ) -> Result<pb::GetFinalizedBlockResponse, WireStatus> {
        SyncService::new(&self.0.core, self.0.network.clone())
            .get_latest_block(request)
            .await
    }
    async fn get_finalized_block(
        &self,
        request: pb::GetFinalizedBlockRequest,
    ) -> Result<pb::GetFinalizedBlockResponse, WireStatus> {
        SyncService::new(&self.0.core, self.0.network.clone())
            .get_finalized_block(request)
            .await
    }
    async fn get_finalization(
        &self,
        request: pb::GetFinalizationRequest,
    ) -> Result<pb::GetFinalizationResponse, WireStatus> {
        SyncService::new(&self.0.core, self.0.network.clone())
            .get_finalization(request)
            .await
    }
    async fn get_operations(
        &self,
        request: pb::GetOperationsRequest,
    ) -> Result<pb::GetOperationsResponse, WireStatus> {
        replication::operations(self.0.core.snapshots.latest(), request).await
    }
    async fn subscribe_finalized(
        &self,
        request: pb::GetLatestBlockRequest,
    ) -> Result<ResponseStream<pb::GetFinalizedBlockResponse>, WireStatus> {
        let stream = SyncService::new(&self.0.core, self.0.network.clone())
            .subscribe_finalized(request)
            .await?;
        Ok(ResponseStream::new(futures_util::stream::unfold(
            (self.clone(), stream),
            |(node, mut stream)| async move { stream.next().await.map(|value| (value, (node, stream))) },
        )))
    }
}

#[derive(Clone)]
struct NodeService {
    id: iroh::EndpointId,
    service_alpns: Vec<String>,
    network: Network,
}
#[allow(refining_impl_trait)]
impl NodeHandler for NodeService {
    async fn get_node_info(
        &self,
        _: swarm::GetNodeInfoRequest,
    ) -> Result<swarm::GetNodeInfoResponse, WireStatus> {
        Ok(swarm::GetNodeInfoResponse {
            node_id: self.id.to_string(),
            service_alpns: self.service_alpns.clone(),
            ..Default::default()
        })
    }
    async fn get_known_peers(
        &self,
        request: swarm::GetKnownPeersRequest,
    ) -> Result<swarm::GetKnownPeersResponse, WireStatus> {
        let peer_ids = self
            .network
            .directory
            .known_peers(peer(self.id), &request.service_alpn, MAX_PEERS)
            .unwrap_or_default()
            .into_iter()
            .map(|id| id.as_bytes().to_vec())
            .collect();
        Ok(swarm::GetKnownPeersResponse { peer_ids })
    }
}

pub(super) async fn dispatch<S>(
    transport: Arc<IrohTransport>,
    server: S,
    context: &runtime::Context,
) where
    S: Dispatcher<IrohTransport> + Send + Sync + 'static,
    S::Error: std::fmt::Display + Send,
{
    let server = Arc::new(server);
    let (incoming, mut requests) = tokio::sync::mpsc::channel(8);
    let mut reader = tokio::task::JoinSet::new();
    // One task owns accept so completing a dispatch cannot cancel a partial frame.
    reader.spawn(async move {
        while let Ok(Some(request)) = transport.accept().await {
            if incoming.send(request).await.is_err() {
                break;
            }
        }
    });
    let mut calls = tokio::task::JoinSet::new();
    loop {
        if calls.len() == 8 {
            let _ = calls.join_next().await;
            continue;
        }
        let request = if calls.is_empty() {
            tokio::select! {
                request = requests.recv() => request,
                () = context.sleep(Duration::from_secs(30)) => break,
            }
        } else {
            tokio::select! {
                _ = calls.join_next() => continue,
                request = requests.recv() => request,
            }
        };
        let Some(request) = request else {
            break;
        };
        let server = server.clone();
        calls.spawn(async move {
            let _ = server.dispatch(request).await;
        });
    }
}

async fn serve(service: SyncService<impl crate::indexer::ChainVerifier>, network: Network) {
    let mut handshakes = hellas_wire::admission::Handshakes::default();
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => {},
            incoming = network.endpoint.accept(), if connections.len() < 64 => {
                let Some(incoming) = incoming else { return; };
                if !handshakes.admit(match incoming.remote_addr() { iroh::endpoint::IncomingAddr::Ip(addr) => Some(addr.ip()), _ => None }, network.runtime.context().current()) { incoming.refuse(); continue; }
                let (service, network) = (service.clone(), network.clone());
                connections.spawn(async move {
                    let context = network.runtime.context();
                    let connection = tokio::select! {
                        connection = incoming => connection,
                        () = context.sleep(RPC_TIMEOUT) => return,
                    };
                    let Ok(connection) = connection else { return; };
                    let id = connection.remote_id();
                    if network.manager().is_blocked(peer(id)) { connection.close(0u32.into(), b"peer quarantined"); return; }
                    let alpn = connection.alpn().to_vec();
                    let transport = Arc::new(IrohTransport::new(connection));
                    if alpn == ChainSync::ALPN.as_bytes() {
                        let server = Admission(ChainSyncServer(service), network.manager());
                        tokio::join!(dispatch(transport, server, context), network.discover(id.into()));
                    } else if alpn == Node::ALPN.as_bytes() {
                        dispatch(transport, hellas_wire::serve::AccountingDispatcher::new(NodeServer(NodeService {
                            id: network.endpoint.id(), service_alpns: vec![Node::ALPN.into(), ChainSync::ALPN.into()], network: network.clone(),
                        }), network.manager()), context).await;
                    }
                });
            }
        }
    }
}

/// Consensus nodes serve their existing archive; no second executor is started.
/// The validator closes this endpoint at shutdown; serving ends with it.
#[cfg(feature = "validator")]
pub(crate) async fn bind_validator_endpoint(
    key: iroh::SecretKey,
    bind: Option<std::net::SocketAddr>,
) -> Result<iroh::Endpoint, Error> {
    let mut builder = iroh::Endpoint::builder(iroh::endpoint::presets::N0)
        .secret_key(key)
        .alpns(vec![
            ChainSync::ALPN.as_bytes().to_vec(),
            Node::ALPN.as_bytes().to_vec(),
        ]);
    if let Some(bind) = bind {
        builder = builder.bind_addr(bind).map_err(storage)?;
    }
    let endpoint = builder.bind().await.map_err(storage)?;
    tracing::info!(chain_peer = %endpoint.id(), "serving finalized chain over iroh");
    Ok(endpoint)
}

#[cfg(feature = "validator")]
pub(crate) async fn serve_validator_endpoint(
    indexer: ChainIndexer<impl crate::indexer::ChainVerifier>,
    activity: tokio::sync::broadcast::Sender<crate::ConsensusActivity>,
    endpoint: iroh::Endpoint,
    snapshots: impl Fn() -> Option<Snapshot> + Send + Sync + 'static,
    verifier: ConsensusVerifier,
    context: runtime::Context,
) {
    let network = Network::new(
        endpoint.clone(),
        Trust::Genesis(Arc::new(verifier)),
        context,
    );
    let (progress, receiver) = watch::channel(NodeState::Ready { height: 0 });
    let service = SyncService {
        snapshots: Arc::new(snapshots),
        indexer,
        progress: receiver,
        network: network.clone(),
    };
    let mut activity = activity.subscribe();
    let runtime = network.runtime.clone();
    let notify = async move {
        // Marshal persistence may finish after consensus reports finalization.
        // A bounded periodic wake also catches that publication and lagged events.
        // It is a deadline, so a stream of other events cannot postpone it.
        let context = runtime.context();
        let mut wake = context.current();
        loop {
            tokio::select! {
                event = activity.recv() => match event {
                    Ok(crate::ConsensusActivity::Finalization { .. })
                    | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {},
                    Ok(_) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                },
                () = context.sleep_until(wake) => wake = context.current() + Duration::from_secs(1),
            }
            progress.send_modify(|_| {});
        }
    };
    tokio::select! {
        _ = serve(service, network) => {},
        _ = notify => {},
    }
    endpoint.close().await;
}

/// ChainSync admission is shared across connections, including the host mount.
struct Admission<S>(S, PeerManager);
impl<T, S> Dispatcher<T> for Admission<S>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send,
    S: Dispatcher<T> + Send + Sync,
{
    type Error = S::Error;
    async fn dispatch(
        &self,
        mut request: hellas_wire::transport::Inbound<T::Stream>,
    ) -> Result<(), Self::Error> {
        use hellas_wire::transport::Stream;
        let permit = request.context.peer.and_then(|id| {
            self.1
                .acquire_rpc(
                    hellas_wire::peers::PeerId::from_bytes(id.0),
                    hellas_wire::peers::RequestKind::new(ChainSync::NAME, "replication"),
                    hellas_wire::peers::RpcObservation::authenticated_transport("iroh"),
                )
                .ok()
        });
        let Some(mut permit) = permit else {
            request
                .stream
                .reset(hellas_wire::WireCode::ResourceExhausted);
            return Ok(());
        };
        let result = self.0.dispatch(request).await;
        match &result {
            Ok(()) => permit.finish_ok(),
            Err(e) => permit.finish_err(e.to_string()),
        }
        result
    }
}
