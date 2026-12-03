use crate::domain::{Digest, Transaction};
use crate::{
    ConsensusActivity, ConsensusInfo, FinalizedBlock, FinalizedBlockQuery, LatestBlock,
    LightClient as LightClientApi, MAX_CANONICAL_TRANSACTION_BYTES, ProposalInfo,
};
use commonware_runtime::Clock as _;
use futures_util::StreamExt as _;
use hellas_auth::authority::UnixMillis;
use hellas_kernel::{Decode as _, Move as KernelMove, Tx as KernelTx};
use hellas_rpc::pb::{
    chain::{
        self as pb, ActivityEvent, FinalizationEvent, FinalizedBlock as ProtoFinalizedBlock,
        FinalizedSnapshot, GetConsensusInfoResponse, GetFinalizationResponse,
        GetFinalizedBlockResponse, GetLatestBlockResponse, GetRelayInfoResponse,
        GetStateRootResponse, GetValidatorsResponse, NotarizationEvent, NotarizeEvent,
        NullificationEvent, NullifyEvent, SubmitTxOutcome as ProtoSubmitTxOutcome,
        SubmitTxResponse, SubmitWorkResponseRequest, activity_event, submit_tx_request,
    },
    services::light_client::{LightClientHandler, LightClientServer},
};
use hellas_rpc::{
    SubmitTxOutcome,
    call::{GeneralSubmitRoute, WorkResponseRoute},
};
use hellas_wire::{PeerIdentity, StreamTransport, TransportContext, WireCode, WireStatus};
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, broadcast},
    task::{JoinHandle, JoinSet},
    time::Duration,
};
use tokio_stream::wrappers::BroadcastStream;
use tokio_tungstenite::accept_async_with_config;
use tracing::{info, warn};

const MAX_CONNECTIONS: usize = 128;
const MAX_CONNECTIONS_PER_IP: usize = 4;
const MAX_CONNECTIONS_PER_SUBNET: usize = 16;
const MAX_DISPATCHES: usize = 16;
const MAX_SUBSCRIPTIONS: usize = 8;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(15 * 60);

type ActivityStream = hellas_rpc::call::ResponseStream<ActivityEvent>;
pub type LightClientServerError = Box<dyn std::error::Error + Send + Sync + 'static>;

#[derive(Clone)]
pub struct LightClientRpc<T> {
    client: T,
    activity_tx: broadcast::Sender<ConsensusActivity>,
    state: LightClientRpcState,
    subscriptions: Arc<Semaphore>,
}

/// Node-scoped concurrency and source-accounting state for light-client RPCs.
///
/// Every transport served by one node must receive a clone of the same state,
/// so reconnecting or opening another connection cannot multiply its bounds.
#[derive(Clone)]
pub struct LightClientRpcState {
    response_route: Arc<WorkResponseRoute>,
    general_route: Arc<GeneralSubmitRoute>,
    general_sources: Arc<tokio::sync::Mutex<SubmissionSourceTable>>,
    response_sources: Arc<tokio::sync::Mutex<SubmissionSourceTable>>,
    /// The node's runtime; activity and relay handshakes are stamped with its time.
    context: Arc<commonware_runtime::tokio::Context>,
}

impl LightClientRpcState {
    pub fn new(context: commonware_runtime::tokio::Context) -> Self {
        Self {
            response_route: Arc::new(WorkResponseRoute::default()),
            general_route: Arc::new(GeneralSubmitRoute::default()),
            general_sources: Arc::new(tokio::sync::Mutex::new(SubmissionSourceTable::default())),
            response_sources: Arc::new(tokio::sync::Mutex::new(SubmissionSourceTable::default())),
            context: Arc::new(context),
        }
    }

    pub(crate) fn now(&self) -> UnixMillis {
        UnixMillis::from(self.context.current())
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum SubmissionSourceKey {
    Anonymous,
    Peer(PeerIdentity),
}

#[derive(Default)]
struct SubmissionSourceTable {
    height: Option<u64>,
    attempts: HashMap<SubmissionSourceKey, u8>,
}

impl SubmissionSourceTable {
    fn consume(&mut self, context: &TransportContext, height: u64) -> bool {
        if self.height.is_none_or(|observed| height > observed) {
            self.height = Some(height);
            self.attempts.clear();
        }
        let key = context
            .vouched_peer()
            .map_or(SubmissionSourceKey::Anonymous, SubmissionSourceKey::Peer);
        if let Some(attempts) = self.attempts.get_mut(&key) {
            if *attempts >= 8 {
                return false;
            }
            *attempts += 1;
            return true;
        }
        if self.attempts.len() >= 256 {
            return false;
        }
        self.attempts.insert(key, 1);
        true
    }
}

impl<T> LightClientRpc<T> {
    pub fn new(
        client: T,
        activity_tx: broadcast::Sender<ConsensusActivity>,
        context: commonware_runtime::tokio::Context,
    ) -> Self {
        Self::with_state(client, activity_tx, LightClientRpcState::new(context))
    }

    pub fn with_state(
        client: T,
        activity_tx: broadcast::Sender<ConsensusActivity>,
        state: LightClientRpcState,
    ) -> Self {
        Self {
            client,
            activity_tx,
            state,
            subscriptions: Arc::new(Semaphore::new(MAX_SUBSCRIPTIONS)),
        }
    }
}

pub async fn spawn_light_client_server<T>(
    addr: SocketAddr,
    client: T,
    activity_tx: broadcast::Sender<ConsensusActivity>,
    state: LightClientRpcState,
) -> io::Result<JoinHandle<()>>
where
    T: LightClientApi,
{
    Ok(spawn_listener(
        TcpListener::bind(addr).await?,
        client,
        activity_tx,
        state,
    ))
}

/// Serves on an already-bound listener, so a caller that needs the address
/// first keeps the port bound instead of releasing and re-binding it.
pub(crate) fn spawn_listener<T>(
    listener: TcpListener,
    client: T,
    activity_tx: broadcast::Sender<ConsensusActivity>,
    state: LightClientRpcState,
) -> JoinHandle<()>
where
    T: LightClientApi,
{
    tokio::spawn(serve_listener(
        listener,
        client,
        activity_tx,
        state,
        hellas_wire::admission::ConnectionSlots::new(
            MAX_CONNECTIONS,
            MAX_CONNECTIONS_PER_IP,
            MAX_CONNECTIONS_PER_SUBNET,
        ),
    ))
}

async fn serve_listener<T: LightClientApi>(
    listener: TcpListener,
    client: T,
    activity_tx: broadcast::Sender<ConsensusActivity>,
    state: LightClientRpcState,
    slots: hellas_wire::admission::ConnectionSlots,
) {
    info!(addr = ?listener.local_addr(), "light client rpc server started");
    let mut connections = JoinSet::new();
    let mut handshakes = hellas_wire::admission::Handshakes::default();
    loop {
        let accepted = tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(connection) => connection,
            Err(err) => {
                warn!(?err, "light client rpc accept failed");
                continue;
            }
        };
        let Some(slot) = slots.try_acquire(Some(peer.ip())) else {
            continue;
        };
        if !handshakes.admit(Some(peer.ip()), state.context.current()) {
            continue;
        }
        let service =
            LightClientRpc::with_state(client.clone(), activity_tx.clone(), state.clone());
        connections.spawn(async move {
            let _slot = slot;
            if let Err(err) = serve_connection(stream, service).await {
                warn!(?err, %peer, "light client rpc connection failed");
            }
        });
    }
}

async fn serve_connection<T>(
    stream: TcpStream,
    service: LightClientRpc<T>,
) -> Result<(), LightClientServerError>
where
    T: LightClientApi,
{
    let ws = service
        .state
        .context
        .timeout(
            HANDSHAKE_TIMEOUT,
            accept_async_with_config(stream, Some(hellas_wire::ws::websocket_config())),
        )
        .await??;
    let transport = hellas_wire::ws::accept_upgraded(ws, None)?;
    serve_light_client_transport(transport, service).await
}

/// No new RPC Open within the idle deadline ends the connection, including quiet
/// subscriptions. Clients can reopen them; keepalives do not extend this budget.
struct IdleTransport<T> {
    transport: T,
    context: Arc<commonware_runtime::tokio::Context>,
}
impl<T: StreamTransport + Sync> StreamTransport for IdleTransport<T> {
    type Stream = T::Stream;
    type Error = T::Error;
    fn context(&self) -> TransportContext {
        self.transport.context()
    }
    async fn open(
        &self,
        method: u32,
        headers: hellas_wire::Metadata,
    ) -> Result<Self::Stream, Self::Error> {
        self.transport.open(method, headers).await
    }
    async fn accept(&self) -> Result<Option<hellas_wire::Inbound<Self::Stream>>, Self::Error> {
        tokio::select! {
            inbound = self.transport.accept() => inbound,
            () = self.context.sleep(IDLE_TIMEOUT) => Ok(None),
        }
    }
}

/// Serve the typed light-client API over any inbound-stream transport.
///
/// Subscriptions have their own smaller budget so they leave room for unary
/// calls. Idle and lifetime deadlines bound silent and continuously busy peers.
pub async fn serve_light_client_transport<T, C>(
    transport: T,
    mut service: LightClientRpc<C>,
) -> Result<(), LightClientServerError>
where
    T: StreamTransport + Send + Sync + 'static,
    T::Stream: 'static,
    <T::Stream as hellas_wire::Stream>::RecvHalf: 'static,
    <T::Stream as hellas_wire::Stream>::SendHalf: 'static,
    C: LightClientApi,
{
    service.subscriptions = Arc::new(Semaphore::new(MAX_SUBSCRIPTIONS));
    let context = service.state.context.clone();
    let lifetime = context.sleep(MAX_CONNECTION_LIFETIME);
    let serving = hellas_wire::serve_dispatched(
        IdleTransport { transport, context },
        "light-client",
        Some(MAX_DISPATCHES),
        || {
            LightClientServer(
                service.clone(),
                service.state.response_route.clone(),
                service.state.general_route.clone(),
            )
        },
    );
    tokio::select! {
        result = serving => result?,
        () = lifetime => {}
    }
    Ok(())
}

#[allow(refining_impl_trait)]
impl<T> LightClientHandler for LightClientRpc<T>
where
    T: LightClientApi,
{
    async fn get_object_proofs(
        &self,
        request: pb::GetObjectProofsRequest,
    ) -> Result<pb::GetObjectProofsResponse, WireStatus> {
        self.client
            .get_object_proofs(request)
            .await
            .map_err(WireStatus::from)
    }

    async fn get_objects(
        &self,
        request: pb::GetObjectProofsRequest,
    ) -> Result<pb::GetObjectsResponse, WireStatus> {
        self.client
            .get_plain_objects(request)
            .await
            .map_err(WireStatus::from)
    }

    async fn subscribe_finalized(
        &self,
        _request: pb::GetLatestBlockRequest,
    ) -> Result<hellas_rpc::call::ResponseStream<GetFinalizedBlockResponse>, WireStatus> {
        let permit = self
            .subscriptions
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                WireStatus::new(
                    WireCode::ResourceExhausted,
                    "connection subscription capacity exhausted",
                )
            })?;
        let client = self.client.clone();
        let stream = BroadcastStream::new(self.activity_tx.subscribe()).filter_map(move |event| {
            let client = client.clone();
            async move {
                match event {
                    Ok(ConsensusActivity::Finalization { .. }) => Some(
                        read_finalized_block(
                            pb::GetFinalizedBlockRequest { query: None },
                            |query| client.get_finalized_block(query),
                        )
                        .await,
                    ),
                    Ok(_) => None,
                    Err(error) => Some(Err(WireStatus::new(
                        WireCode::Unavailable,
                        error.to_string(),
                    ))),
                }
            }
        });
        // Acknowledge only after the broadcast receiver is installed. A client
        // can then read the tip without missing a finalization during that read.
        let ready = futures_util::stream::once(std::future::ready(Ok(GetFinalizedBlockResponse {
            block: None,
        })));
        let stream = ready.chain(stream);
        Ok(hellas_rpc::call::ResponseStream::new(stream.map(
            move |event| {
                let _permit = &permit;
                event
            },
        )))
    }

    fn get_state_root(
        &self,
        _request: pb::GetStateRootRequest,
    ) -> impl Future<Output = Result<GetStateRootResponse, WireStatus>> + Send {
        let client = self.client.clone();
        async move {
            let state_root = client.get_state_root().await.map_err(WireStatus::from)?;
            Ok(GetStateRootResponse {
                state_root: state_root.map(|root| root.to_vec()),
            })
        }
    }

    fn get_finalization(
        &self,
        request: pb::GetFinalizationRequest,
    ) -> impl Future<Output = Result<GetFinalizationResponse, WireStatus>> + Send {
        let client = self.client.clone();
        async move { read_finalization(request, |payload| client.get_finalization(payload)).await }
    }

    fn get_latest_block(
        &self,
        _request: pb::GetLatestBlockRequest,
    ) -> impl Future<Output = Result<GetLatestBlockResponse, WireStatus>> + Send {
        let client = self.client.clone();
        async move {
            let latest = client.get_latest_block().await.map_err(WireStatus::from)?;
            Ok(latest_block_response(latest))
        }
    }

    fn get_finalized_block(
        &self,
        request: pb::GetFinalizedBlockRequest,
    ) -> impl Future<Output = Result<GetFinalizedBlockResponse, WireStatus>> + Send {
        let client = self.client.clone();
        async move { read_finalized_block(request, |query| client.get_finalized_block(query)).await }
    }

    fn get_applied_finalized_block(
        &self,
        request: pb::GetFinalizedBlockRequest,
    ) -> impl Future<Output = Result<GetFinalizedBlockResponse, WireStatus>> + Send {
        let client = self.client.clone();
        async move {
            read_finalized_block(request, |query| client.get_applied_finalized_block(query)).await
        }
    }

    fn submit_tx(
        &self,
        request: pb::SubmitTxRequest,
        context: TransportContext,
    ) -> impl Future<Output = Result<SubmitTxResponse, WireStatus>> + Send {
        let client = self.client.clone();
        async move {
            let tx = transaction_from_proto(request)?;
            if tx.response().is_some() {
                return Err(WireStatus::new(
                    WireCode::InvalidArgument,
                    "channel answers must use SubmitWorkResponse",
                ));
            }
            if crate::light_client::canonical_submission_size(&tx) > MAX_CANONICAL_TRANSACTION_BYTES
            {
                return Err(WireStatus::new(
                    WireCode::InvalidArgument,
                    format!(
                        "canonical transaction exceeds {MAX_CANONICAL_TRANSACTION_BYTES} bytes"
                    ),
                ));
            }
            let height = client
                .get_latest_block()
                .await
                .map_err(WireStatus::from)?
                .map_or(0, |latest| latest.height);
            if !self
                .state
                .general_sources
                .lock()
                .await
                .consume(&context, height)
            {
                return Ok(SubmitTxResponse {
                    outcome: ProtoSubmitTxOutcome::Full as i32,
                });
            }
            let outcome = client.submit_tx(tx).await.map_err(WireStatus::from)?;
            Ok(SubmitTxResponse {
                outcome: submit_tx_outcome_to_proto(outcome) as i32,
            })
        }
    }

    fn submit_work_response(
        &self,
        request: SubmitWorkResponseRequest,
        context: TransportContext,
    ) -> impl Future<Output = Result<SubmitTxResponse, WireStatus>> + Send {
        let client = self.client.clone();
        async move {
            let response = KernelMove::decode_exact(&request.response).map_err(|_| {
                WireStatus::new(
                    WireCode::InvalidArgument,
                    "response must be one canonical channel move",
                )
            })?;
            let tx = Transaction::Kernel(KernelTx::move_action(response));
            if tx.response().is_none() {
                return Err(WireStatus::new(
                    WireCode::InvalidArgument,
                    "SubmitWorkResponse requires Raise or Concede",
                ));
            }
            let height = client
                .get_latest_block()
                .await
                .map_err(WireStatus::from)?
                .map_or(0, |latest| latest.height);
            if !self
                .state
                .response_sources
                .lock()
                .await
                .consume(&context, height)
            {
                return Ok(SubmitTxResponse {
                    outcome: ProtoSubmitTxOutcome::Full as i32,
                });
            }
            let outcome = client.submit_tx(tx).await.map_err(WireStatus::from)?;
            Ok(SubmitTxResponse {
                outcome: submit_tx_outcome_to_proto(outcome) as i32,
            })
        }
    }

    fn subscribe_activity(
        &self,
        request: pb::SubscribeActivityRequest,
    ) -> impl Future<Output = Result<ActivityStream, WireStatus>> + Send {
        let activity_tx = self.activity_tx.clone();
        let subscriptions = self.subscriptions.clone();
        let state = self.state.clone();
        async move {
            let permit = subscriptions.try_acquire_owned().map_err(|_| {
                WireStatus::new(
                    WireCode::ResourceExhausted,
                    "connection subscription capacity exhausted",
                )
            })?;
            let urgent_events = request.urgent_events;
            let stream = BroadcastStream::new(activity_tx.subscribe()).filter_map(move |event| {
                let urgent_events = urgent_events.clone();
                let observed = state.now();
                async move {
                    match event {
                        Ok(activity) if activity_is_requested(&urgent_events, &activity) => {
                            Some(Ok(activity_to_proto(activity, observed)))
                        }
                        Ok(_) => None,
                        Err(err) => Some(Err(WireStatus::new(
                            WireCode::Unavailable,
                            format!("activity stream lagged: {err}"),
                        ))),
                    }
                }
            });
            Ok(ActivityStream::new(stream.map(move |event| {
                // The stream owns its subscription budget through cancellation.
                let _permit = &permit;
                event
            })))
        }
    }

    fn get_validators(
        &self,
        _request: pb::GetValidatorsRequest,
    ) -> impl Future<Output = Result<GetValidatorsResponse, WireStatus>> + Send {
        let client = self.client.clone();
        async move {
            let validators = client.get_validators().await.map_err(WireStatus::from)?;
            Ok(GetValidatorsResponse { validators })
        }
    }

    async fn get_relay_info(
        &self,
        _request: pb::GetRelayInfoRequest,
    ) -> Result<GetRelayInfoResponse, WireStatus> {
        Ok(GetRelayInfoResponse {
            relay_version: String::new(),
            relay_rev: String::new(),
            node_rpc_version: env!("CARGO_PKG_VERSION").to_string(),
            node_rpc_rev: option_env!("GIT_REV").unwrap_or("unknown").to_string(),
        })
    }

    fn get_consensus_info(
        &self,
        _request: pb::GetConsensusInfoRequest,
    ) -> impl Future<Output = Result<GetConsensusInfoResponse, WireStatus>> + Send {
        let client = self.client.clone();
        async move {
            let info = client
                .get_consensus_info()
                .await
                .map_err(WireStatus::from)?;
            Ok(consensus_info_response(info))
        }
    }
}

fn consensus_info_response(info: ConsensusInfo) -> GetConsensusInfoResponse {
    GetConsensusInfoResponse {
        validators: info.validators,
        threshold_identity: info.threshold_identity,
        network_id: info.network_id,
    }
}

fn digest_from_bytes(bytes: Vec<u8>, field: &'static str) -> Result<Digest, WireStatus> {
    let len = bytes.len();
    let raw: [u8; 32] = bytes.try_into().map_err(|_| {
        WireStatus::new(
            WireCode::InvalidArgument,
            format!("{field} must be 32 bytes, got {len}"),
        )
    })?;
    Ok(Digest::from(raw))
}

fn submit_tx_outcome_to_proto(outcome: SubmitTxOutcome) -> ProtoSubmitTxOutcome {
    match outcome {
        SubmitTxOutcome::Enqueued => ProtoSubmitTxOutcome::Enqueued,
        SubmitTxOutcome::Duplicate => ProtoSubmitTxOutcome::Duplicate,
        SubmitTxOutcome::Full => ProtoSubmitTxOutcome::Full,
        SubmitTxOutcome::ValidationRejected => ProtoSubmitTxOutcome::ValidationRejected,
    }
}

fn transaction_from_proto(request: pb::SubmitTxRequest) -> Result<Transaction, WireStatus> {
    match request
        .tx
        .ok_or_else(|| WireStatus::new(WireCode::InvalidArgument, "missing transaction"))?
    {
        submit_tx_request::Tx::KernelTx(bytes) => kernel_from_proto(&bytes),
    }
}

fn kernel_from_proto(bytes: &[u8]) -> Result<Transaction, WireStatus> {
    KernelTx::decode_exact(bytes)
        .map(Transaction::Kernel)
        .map_err(|_| {
            WireStatus::new(
                WireCode::InvalidArgument,
                "invalid canonical kernel transaction",
            )
        })
}

fn latest_block_response(latest: Option<LatestBlock>) -> GetLatestBlockResponse {
    GetLatestBlockResponse {
        latest: latest.map(latest_block_to_proto),
    }
}

pub(crate) fn finalized_block_query_from_proto(
    request: pb::GetFinalizedBlockRequest,
) -> Result<FinalizedBlockQuery, WireStatus> {
    match request.query {
        Some(pb::get_finalized_block_request::Query::Height(height)) => {
            Ok(FinalizedBlockQuery::Height(height))
        }
        Some(pb::get_finalized_block_request::Query::Payload(payload)) => Ok(
            FinalizedBlockQuery::Payload(digest_from_bytes(payload, "payload")?),
        ),
        None => Ok(FinalizedBlockQuery::Latest),
    }
}

pub(crate) fn finalized_block_response(block: Option<FinalizedBlock>) -> GetFinalizedBlockResponse {
    GetFinalizedBlockResponse {
        block: block.map(finalized_block_to_proto),
    }
}

pub(crate) fn finalized_block_to_proto(block: FinalizedBlock) -> ProtoFinalizedBlock {
    ProtoFinalizedBlock {
        snapshot: Some(latest_block_to_proto(block.snapshot)),
        block: block.block,
    }
}

pub(crate) fn latest_block_to_proto(latest: LatestBlock) -> FinalizedSnapshot {
    FinalizedSnapshot {
        height: latest.height,
        payload: latest.payload.to_vec(),
        state_root: latest.state_root.to_vec(),
        finalization: latest.finalization,
    }
}

fn proposal_to_proto(proposal: ProposalInfo) -> pb::ProposalInfo {
    pb::ProposalInfo {
        epoch: proposal.epoch,
        view: proposal.view,
        parent_view: proposal.parent_view,
        parent_payload: proposal.parent_payload.to_vec(),
        payload: proposal.payload.to_vec(),
    }
}

fn activity_kind(activity: &ConsensusActivity) -> i32 {
    match activity {
        ConsensusActivity::Notarize { .. } => pb::ActivityEventKind::Notarize as i32,
        ConsensusActivity::Notarization { .. } => pb::ActivityEventKind::Notarization as i32,
        ConsensusActivity::Nullify { .. } => pb::ActivityEventKind::Nullify as i32,
        ConsensusActivity::Nullification { .. } => pb::ActivityEventKind::Nullification as i32,
        ConsensusActivity::Finalization { .. } => pb::ActivityEventKind::Finalization as i32,
    }
}

fn activity_is_requested(urgent_events: &[i32], activity: &ConsensusActivity) -> bool {
    urgent_events.is_empty() || urgent_events.contains(&activity_kind(activity))
}

fn activity_to_proto(activity: ConsensusActivity, observed: UnixMillis) -> ActivityEvent {
    let event = match activity {
        ConsensusActivity::Notarize {
            proposal,
            signer,
            signature,
        } => activity_event::Event::Notarize(NotarizeEvent {
            proposal: Some(proposal_to_proto(proposal)),
            signer,
            signature,
        }),
        ConsensusActivity::Notarization {
            proposal,
            signers,
            certificate,
        } => activity_event::Event::Notarization(NotarizationEvent {
            proposal: Some(proposal_to_proto(proposal)),
            signers,
            certificate,
        }),
        ConsensusActivity::Nullify {
            epoch,
            view,
            signer,
            signature,
        } => activity_event::Event::Nullify(NullifyEvent {
            epoch,
            view,
            signer,
            signature,
        }),
        ConsensusActivity::Nullification {
            epoch,
            view,
            signers,
            certificate,
        } => activity_event::Event::Nullification(NullificationEvent {
            epoch,
            view,
            signers,
            certificate,
        }),
        ConsensusActivity::Finalization {
            proposal,
            signers,
            certificate,
        } => activity_event::Event::Finalization(FinalizationEvent {
            proposal: Some(proposal_to_proto(proposal)),
            signers,
            certificate,
        }),
    };
    ActivityEvent {
        event: Some(event),
        // The validator is the first observer in the transport path. Relays
        // may append later observations, preserving this source timestamp.
        relay_timestamps: vec![observed.0],
        edge_colo: String::new(),
    }
}

#[cfg(all(test, feature = "validator"))]
mod tests;

/// Shared finalized read semantics for LightClient and ChainSync.
pub(crate) async fn read_finalized_block<F, R>(
    request: pb::GetFinalizedBlockRequest,
    read: F,
) -> Result<GetFinalizedBlockResponse, WireStatus>
where
    F: FnOnce(FinalizedBlockQuery) -> R,
    R: Future<Output = Result<Option<FinalizedBlock>, crate::QueryError>>,
{
    Ok(finalized_block_response(
        read(finalized_block_query_from_proto(request)?).await?,
    ))
}
pub(crate) async fn read_finalization<F, R>(
    request: pb::GetFinalizationRequest,
    read: F,
) -> Result<GetFinalizationResponse, WireStatus>
where
    F: FnOnce(Digest) -> R,
    R: Future<Output = Result<Option<Vec<u8>>, crate::QueryError>>,
{
    Ok(GetFinalizationResponse {
        certificate: read(digest_from_bytes(request.payload, "payload")?).await?,
    })
}
