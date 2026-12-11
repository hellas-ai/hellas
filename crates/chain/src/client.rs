use crate::domain::{Digest, ObjectId, SettlementKey, Transaction};
use crate::{
    ConsensusInfo, FinalizedBlock, FinalizedBlockQuery, LatestBlock, LightClient, ObjectSnapshot,
    QueryError, Verified,
};
use hellas_kernel::Encode as _;
use hellas_rpc::{
    SubmitTxOutcome as DomainSubmitTxOutcome,
    call::StreamingCall,
    observe::{LEVEL, TARGET, Timing},
    pb::{chain::*, services::light_client::LightClientClientImpl},
};
use hellas_wire::mux::MuxTransport;
use std::sync::{Arc, Mutex, MutexGuard};

mod finalized;
mod objects;

pub use finalized::FinalizedBlocks;

pub use objects::TrustedReader;

/// The WebSocket carrier to one endpoint. Servers close idle and long-lived
/// connections; the next call after a close opens a fresh one, so a close is
/// never a failed request. Nor is a closing server's refusal of a call it
/// never ran: the call is made once more on a fresh carrier.
struct Connection {
    address: String,
    transport: std::sync::Mutex<MuxTransport>,
}

impl Connection {
    async fn open(address: String) -> Result<Self, QueryError> {
        let transport = connect_transport(&address).await?;
        Ok(Self {
            address,
            transport: std::sync::Mutex::new(transport),
        })
    }

    fn current(&self) -> MuxTransport {
        self.transport
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// A client on the live carrier, reconnecting if the server closed it.
    async fn client(&self) -> Result<LightClientClientImpl<MuxTransport>, QueryError> {
        let current = self.current();
        if !current.is_closed() {
            return Ok(LightClientClientImpl::new(current));
        }
        let fresh = connect_transport(&self.address).await?;
        let mut transport = self
            .transport
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A concurrent call may have replaced it first; keep the live one.
        if transport.is_closed() {
            *transport = fresh;
        }
        Ok(LightClientClientImpl::new(transport.clone()))
    }

    /// Run one read on the live carrier, and once more on a fresh carrier if
    /// the server's mux refused a stream of it. The unit of retry is the
    /// whole `read`, which may make several RPCs (a tip and the block that
    /// authenticates it). It can only read, through [`ReadClient`], so
    /// running it again is safe even if an earlier RPC of it ran. A refusal
    /// is a Reset the server's mux sends before dispatch, never a handler's
    /// word (hellas-wire guarantees this), so the refused RPC itself never
    /// ran. A second refusal is returned.
    async fn read<T, F>(&self, mut read: impl FnMut(ReadClient) -> F) -> Result<T, QueryError>
    where
        F: Future<Output = Result<T, QueryError>>,
    {
        match read(ReadClient(self.client().await?)).await {
            Err(QueryError::Refused(_)) => read(ReadClient(self.client().await?)).await,
            result => result,
        }
    }

    /// Submit `tx` once, and once more on a fresh carrier if the server's
    /// mux refused the stream: a refused submission never reached the
    /// validator. The submission is the only RPC, so nothing else repeats.
    async fn submit(&self, tx: Transaction) -> Result<DomainSubmitTxOutcome, QueryError> {
        match submit_over(&self.client().await?, tx.clone()).await {
            Err(QueryError::Refused(_)) => submit_over(&self.client().await?, tx).await,
            result => result,
        }
    }
}

/// A light-client client that can only read. [`Connection::read`] may run
/// its operation twice, so the operation gets one of these rather than a
/// full client: it cannot submit, and running it again changes nothing.
pub(crate) struct ReadClient(LightClientClientImpl<MuxTransport>);

macro_rules! reads {
    ($($method:ident($request:ty) -> $response:ty;)*) => {
        impl ReadClient {$(
            pub(crate) async fn $method(
                &self,
                request: $request,
            ) -> Result<$response, hellas_wire::WireStatus> {
                self.0.$method(request).await
            }
        )*}
    };
}

reads! {
    get_object_proofs(GetObjectProofsRequest) -> GetObjectProofsResponse;
    get_objects(GetObjectProofsRequest) -> GetObjectsResponse;
    get_finalization(GetFinalizationRequest) -> GetFinalizationResponse;
    get_latest_block(GetLatestBlockRequest) -> GetLatestBlockResponse;
    get_finalized_block(GetFinalizedBlockRequest) -> GetFinalizedBlockResponse;
    get_applied_finalized_block(GetFinalizedBlockRequest) -> GetFinalizedBlockResponse;
    get_validators(GetValidatorsRequest) -> GetValidatorsResponse;
    get_consensus_info(GetConsensusInfoRequest) -> GetConsensusInfoResponse;
    get_relay_info(GetRelayInfoRequest) -> GetRelayInfoResponse;
    subscribe_finalized(GetLatestBlockRequest) -> StreamingCall<GetFinalizedBlockResponse>;
    subscribe_activity(SubscribeActivityRequest) -> StreamingCall<ActivityEvent>;
}

/// Wire-backed light client that connects to a remote validator or relay.
#[derive(Clone)]
pub struct RemoteLightClient {
    sources: Arc<Sources>,
    validators: Arc<[String]>,
    proof_verifier: std::sync::Arc<crate::proof_verify::ProofVerifier>,
}

impl RemoteLightClient {
    pub(crate) fn pinned_network(&self) -> hellas_kernel::NetworkId {
        self.proof_verifier.network()
    }

    /// Connect to a WebSocket endpoint.
    pub async fn connect(
        addr: impl Into<String>,
        proof_verifier: std::sync::Arc<crate::proof_verify::ProofVerifier>,
    ) -> Result<Self, QueryError> {
        Ok(Self {
            sources: Arc::new(Sources {
                active: Mutex::new(ActiveSource {
                    connection: Arc::new(Connection::open(addr.into()).await?),
                    seeking: false,
                    finalized: 0,
                    applied: 0,
                }),
                changed: Default::default(),
            }),
            validators: Arc::default(),
            proof_verifier,
        })
    }

    /// Subscribe to the consensus activity stream.
    ///
    /// A server-streaming call is open once its request is written, so a
    /// refusal arrives as the stream's first item, or as its end. Before any
    /// event, that is a refused open, and the subscription is made once more
    /// on a fresh carrier.
    pub async fn subscribe_activity(
        &self,
        urgent_events: Vec<ActivityEventKind>,
    ) -> Result<
        futures_util::stream::BoxStream<'static, Result<ActivityEvent, QueryError>>,
        QueryError,
    > {
        use futures_util::StreamExt as _;
        let request = SubscribeActivityRequest {
            urgent_events: urgent_events.into_iter().map(|k| k as i32).collect(),
        };
        let source = self.sources.connection();
        let subscribe = move |source: Arc<Connection>, request: SubscribeActivityRequest| async move {
            source
                .read(|client| {
                    let request = request.clone();
                    async move {
                        client
                            .subscribe_activity(request)
                            .await
                            .map_err(QueryError::from)
                    }
                })
                .await
        };
        let mut call = Some(subscribe(source.clone(), request.clone()).await?);
        Ok(async_stream::try_stream! {
            let mut may_retry = true;
            loop {
                let refused = |status: &hellas_wire::WireStatus, may_retry: bool| {
                    may_retry && status.code == hellas_wire::WireCode::Refused
                };
                let Some(current) = call.as_mut() else { break };
                match current.next().await {
                    Some(Ok(event)) => {
                        may_retry = false;
                        yield event;
                    }
                    Some(Err(status)) if refused(&status, may_retry) => {
                        may_retry = false;
                        call = Some(subscribe(source.clone(), request.clone()).await?);
                    }
                    Some(Err(status)) => Err(QueryError::from(status))?,
                    None => match call.take().expect("a live call").finish() {
                        Ok(_) => break,
                        Err(status) if refused(&status, may_retry) => {
                            may_retry = false;
                            call = Some(subscribe(source.clone(), request.clone()).await?);
                        }
                        Err(status) => Err(QueryError::from(status))?,
                    },
                }
            }
        }
        .boxed())
    }

    /// Fetch transport/version metadata from the connected validator path.
    pub async fn get_relay_info(&self) -> Result<GetRelayInfoResponse, QueryError> {
        self.read(|client| async move {
            client
                .get_relay_info(GetRelayInfoRequest {})
                .await
                .map_err(QueryError::from)
        })
        .await
    }
}

struct ActiveSource {
    connection: Arc<Connection>,
    seeking: bool,
    finalized: u64,
    applied: u64,
}

impl ActiveSource {
    fn floor(&self) -> u64 {
        self.finalized.max(self.applied)
    }
}

struct Sources {
    active: Mutex<ActiveSource>,
    changed: event_listener::Event,
}

impl Sources {
    fn active(&self) -> MutexGuard<'_, ActiveSource> {
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn connection(&self) -> Arc<Connection> {
        self.active().connection.clone()
    }

    /// A proof and a handoff commit under this same lock. Once the old source
    /// fails, its in-flight replies cannot change the floor for its replacement.
    fn verified(
        &self,
        source: &Arc<Connection>,
    ) -> Result<MutexGuard<'_, ActiveSource>, QueryError> {
        let active = self.active();
        if active.seeking || !Arc::ptr_eq(source, &active.connection) {
            return Err(QueryError::StateUnavailable(
                "the finalized source changed during the read".into(),
            ));
        }
        Ok(active)
    }

    /// Listen before checking the connection so a concurrent handoff cannot be missed.
    async fn while_current<T>(
        &self,
        source: &Arc<Connection>,
        seeking: bool,
        work: impl Future<Output = T>,
    ) -> Option<T> {
        let changed = self.changed.listen();
        {
            let active = self.active();
            if active.seeking != seeking || !Arc::ptr_eq(source, &active.connection) {
                return None;
            }
        }
        futures_util::pin_mut!(changed, work);
        match futures_util::future::select(changed, work).await {
            futures_util::future::Either::Left(_) => None,
            futures_util::future::Either::Right((output, _)) => Some(output),
        }
    }
}

fn record_progress(known: &mut u64, height: u64, latest: bool) -> Result<(), QueryError> {
    if latest && height < *known {
        return Err(QueryError::StateUnavailable(format!(
            "remote tip {height} is behind verified height {known}"
        )));
    }
    *known = height.max(*known);
    Ok(())
}

async fn submit_over(
    client: &LightClientClientImpl<MuxTransport>,
    tx: Transaction,
) -> Result<DomainSubmitTxOutcome, QueryError> {
    if let Some(response) = tx.response() {
        let mut bytes = vec![0_u8; response.encoded_size()];
        let written = response.write_to(&mut bytes);
        bytes.truncate(written);
        let response = client
            .submit_work_response(SubmitWorkResponseRequest { response: bytes })
            .await
            .map_err(QueryError::from)?;
        return submit_tx_outcome_from_proto(response.outcome);
    }
    let response = client
        .submit_tx(transaction_to_proto(tx)?)
        .await
        .map_err(QueryError::from)?;
    submit_tx_outcome_from_proto(response.outcome)
}

/// Full nodes only forward submissions; this path cannot return chain reads.
#[cfg(feature = "full-node")]
pub(crate) async fn forward_submission(
    address: &str,
    tx: Transaction,
) -> Result<DomainSubmitTxOutcome, QueryError> {
    let transport = connect_transport(address).await?;
    submit_over(&LightClientClientImpl::new(transport), tx).await
}

async fn connect_transport(addr: &str) -> Result<MuxTransport, QueryError> {
    #[cfg(target_family = "wasm")]
    {
        hellas_wire::ws::wasm::connect(addr)
            .await
            .map_err(|error| QueryError::Connect(error.to_string()))
    }
    #[cfg(all(not(target_family = "wasm"), feature = "client"))]
    {
        hellas_wire::ws::connect(addr)
            .await
            .map_err(|error| QueryError::Connect(error.to_string()))
    }
    #[cfg(all(not(target_family = "wasm"), not(feature = "client")))]
    {
        let _ = addr;
        Err(QueryError::Connect(
            "the wasm-client feature can only connect on a wasm target".to_string(),
        ))
    }
}

impl RemoteLightClient {
    async fn read<T, F>(&self, read: impl FnMut(ReadClient) -> F) -> Result<T, QueryError>
    where
        F: Future<Output = Result<T, QueryError>>,
    {
        self.sources.connection().read(read).await
    }

    /// Completes once the current carrier has ended.
    #[cfg(all(test, feature = "validator"))]
    pub(crate) async fn carrier_closed(&self) {
        self.sources.connection().current().closed().await;
    }
}

impl LightClient for RemoteLightClient {
    /// The raw proven reply, for callers that verify it themselves.
    async fn get_object_proofs(
        &self,
        request: GetObjectProofsRequest,
    ) -> Result<GetObjectProofsResponse, QueryError> {
        self.read(|client| {
            let request = request.clone();
            async move {
                client
                    .get_object_proofs(request)
                    .await
                    .map_err(QueryError::from)
            }
        })
        .await
    }

    /// A remote source serves only proven reads; relays do not pass on
    /// unproven objects.
    async fn get_plain_objects(
        &self,
        _request: GetObjectProofsRequest,
    ) -> Result<hellas_rpc::pb::chain::GetObjectsResponse, QueryError> {
        Err(QueryError::StateUnavailable(
            "current objects are unavailable".into(),
        ))
    }

    async fn get_objects(
        &self,
        keys: Vec<crate::domain::ObjectKey>,
    ) -> Result<Option<Verified<ObjectSnapshot>>, QueryError> {
        Box::pin(objects::read(self, keys, None)).await
    }

    async fn get_holdings(
        &self,
        owner: SettlementKey,
        after: Option<crate::domain::ObjectKey>,
    ) -> Result<Option<Verified<ObjectSnapshot>>, QueryError> {
        Box::pin(objects::read(
            self,
            Vec::new(),
            Some((owner, after.map(crate::domain::ObjectKey::id))),
        ))
        .await
    }

    fn get_finalization(
        &self,
        payload: Digest,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, QueryError>> + Send {
        let this = self.clone();
        async move {
            let response = this
                .read(|client| async move {
                    client
                        .get_finalization(GetFinalizationRequest {
                            payload: payload.to_vec(),
                        })
                        .await
                        .map_err(QueryError::from)
                })
                .await?;
            Ok(response.certificate)
        }
    }

    fn get_latest_block(
        &self,
    ) -> impl Future<Output = Result<Option<LatestBlock>, QueryError>> + Send {
        let this = self.clone();
        let verifier = self.proof_verifier.clone();
        async move {
            let source = this.sources.connection();
            // The tip and the block that authenticates it are one read: a
            // refusal of either repeats both on a fresh carrier.
            let latest = source
                .read(|client| {
                    let verifier = verifier.clone();
                    async move {
                        let response = client
                            .get_latest_block(GetLatestBlockRequest {})
                            .await
                            .map_err(QueryError::from)?;
                        let latest = response.latest.map(latest_block_from_proto).transpose()?;
                        if let Some(snapshot) = &latest {
                            authenticate_snapshot(&client, snapshot, &verifier).await?;
                        }
                        Ok(latest)
                    }
                })
                .await?;
            if let Some(snapshot) = &latest {
                record_progress(
                    &mut this.sources.verified(&source)?.finalized,
                    snapshot.height,
                    true,
                )?;
            }
            Ok(latest)
        }
    }

    fn get_finalized_block(
        &self,
        query: FinalizedBlockQuery,
    ) -> impl Future<Output = Result<Option<FinalizedBlock>, QueryError>> + Send {
        let this = self.clone();
        let verifier = self.proof_verifier.clone();
        async move {
            let source = this.sources.connection();
            let response = source
                .read(|client| async move {
                    client
                        .get_finalized_block(finalized_block_query_to_proto(query))
                        .await
                        .map_err(QueryError::from)
                })
                .await?;
            let block = response.block.map(finalized_block_from_proto).transpose()?;
            if let Some(block) = &block {
                verifier
                    .verify_finalized(block.clone(), crate::proof_verify::ProofQuery::Block(query))
                    .map_err(|error| QueryError::Remote(error.to_string()))?;
                record_progress(
                    &mut this.sources.verified(&source)?.finalized,
                    block.snapshot.height,
                    matches!(query, FinalizedBlockQuery::Latest),
                )?;
            }
            Ok(block)
        }
    }

    fn get_applied_finalized_block(
        &self,
        query: FinalizedBlockQuery,
    ) -> impl Future<Output = Result<Option<FinalizedBlock>, QueryError>> + Send {
        let state = self.clone();
        let verifier = self.proof_verifier.clone();
        async move {
            let source = state.sources.connection();
            let response = source
                .read(|client| async move {
                    client
                        .get_applied_finalized_block(finalized_block_query_to_proto(query))
                        .await
                        .map_err(QueryError::from)
                })
                .await?;
            let block = response.block.map(finalized_block_from_proto).transpose()?;
            if let Some(block) = &block {
                verifier
                    .verify_finalized(block.clone(), crate::proof_verify::ProofQuery::Block(query))
                    .map_err(|error| QueryError::Remote(error.to_string()))?;
                if matches!(query, FinalizedBlockQuery::Latest) {
                    record_progress(
                        &mut state.sources.verified(&source)?.applied,
                        block.snapshot.height,
                        true,
                    )?;
                }
            }
            Ok(block)
        }
    }

    fn submit_tx(
        &self,
        tx: Transaction,
    ) -> impl Future<Output = Result<DomainSubmitTxOutcome, QueryError>> + Send {
        let this = self.clone();
        // Boxed: a transaction and its RPC call are large, and every chain
        // caller would otherwise compose them inline in its own future.
        Box::pin(async move {
            // `rpc_ms`: one submission to one validator, measured where a
            // submitter actually waits — the whole call, not the part of
            // it this process can see. This client speaks to one
            // validator, so one sample is one validator's term; the reader
            // takes the maximum over validators. The server's own
            // `response_worker_ms` and `validation_ms` run inside this
            // interval, so adding all three over-counts, which errs on
            // the safe side.
            let responding = tx.response().is_some();
            let called = Timing::start();
            // A refused submission never reached the validator, so it is
            // sent once more on a fresh carrier.
            let outcome = this.sources.connection().submit(tx).await;
            if let Some(ms) = called.ms() {
                tracing::event!(
                    name: "rpc_ms",
                    target: TARGET,
                    LEVEL,
                    method = if responding { "SubmitWorkResponse" } else { "SubmitTx" },
                    answered = outcome.is_ok(),
                    ms,
                );
            }
            outcome
        })
    }

    fn get_validators(&self) -> impl Future<Output = Result<Vec<String>, QueryError>> + Send {
        let this = self.clone();
        async move {
            let resp = this
                .read(|client| async move {
                    client
                        .get_validators(GetValidatorsRequest {})
                        .await
                        .map_err(QueryError::from)
                })
                .await?;
            Ok(resp.validators)
        }
    }

    fn get_consensus_info(&self) -> impl Future<Output = Result<ConsensusInfo, QueryError>> + Send {
        let this = self.clone();
        async move {
            let resp = this
                .read(|client| async move {
                    client
                        .get_consensus_info(GetConsensusInfoRequest {})
                        .await
                        .map_err(QueryError::from)
                })
                .await?;
            if resp.threshold_identity.is_empty() {
                return Err(QueryError::Remote(
                    "threshold identity was empty".to_string(),
                ));
            }
            if resp.network_id.is_empty() {
                return Err(QueryError::Remote("network id was empty".to_string()));
            }
            Ok(ConsensusInfo {
                validators: resp.validators,
                threshold_identity: resp.threshold_identity,
                network_id: resp.network_id,
            })
        }
    }
}

async fn authenticate_snapshot(
    client: &ReadClient,
    snapshot: &LatestBlock,
    verifier: &crate::proof_verify::ProofVerifier,
) -> Result<(), QueryError> {
    let response = client
        .get_finalized_block(finalized_block_query_to_proto(
            FinalizedBlockQuery::Payload(snapshot.payload),
        ))
        .await
        .map_err(QueryError::from)?;
    let block = finalized_block_from_proto(
        response
            .block
            .ok_or_else(|| QueryError::Remote("canonical snapshot block was missing".into()))?,
    )?;
    verifier
        .verify_finalized(
            block.clone(),
            crate::proof_verify::ProofQuery::Block(FinalizedBlockQuery::Payload(snapshot.payload)),
        )
        .map_err(|error| QueryError::Remote(error.to_string()))?;
    if block.snapshot != *snapshot {
        return Err(QueryError::Remote(
            "listing snapshot differs from certified block".into(),
        ));
    }
    Ok(())
}

pub(crate) fn finalized_block_from_proto(
    block: hellas_rpc::pb::chain::FinalizedBlock,
) -> Result<FinalizedBlock, QueryError> {
    let snapshot = block
        .snapshot
        .ok_or_else(|| QueryError::Remote("FinalizedBlock had no snapshot".into()))?;
    Ok(FinalizedBlock {
        snapshot: latest_block_from_proto(snapshot)?,
        block: block.block,
    })
}

pub(crate) fn finalized_block_query_to_proto(
    query: FinalizedBlockQuery,
) -> GetFinalizedBlockRequest {
    let query = match query {
        FinalizedBlockQuery::Latest => None,
        FinalizedBlockQuery::Height(height) => {
            Some(get_finalized_block_request::Query::Height(height))
        }
        FinalizedBlockQuery::Payload(payload) => Some(get_finalized_block_request::Query::Payload(
            payload.to_vec(),
        )),
    };
    GetFinalizedBlockRequest { query }
}

fn latest_block_from_proto(snapshot: FinalizedSnapshot) -> Result<LatestBlock, QueryError> {
    let payload: [u8; 32] = snapshot
        .payload
        .try_into()
        .map_err(|_| QueryError::Remote("payload was not 32 bytes".to_string()))?;
    let state_root: [u8; 32] = snapshot
        .state_root
        .try_into()
        .map_err(|_| QueryError::Remote("state_root was not 32 bytes".to_string()))?;
    if snapshot.finalization.is_empty() {
        return Err(QueryError::Remote("finalization was empty".to_string()));
    }
    Ok(LatestBlock {
        height: snapshot.height,
        payload: Digest::from(payload),
        state_root: Digest::from(state_root),
        finalization: snapshot.finalization,
    })
}

fn transaction_to_proto(tx: Transaction) -> Result<SubmitTxRequest, QueryError> {
    if crate::light_client::canonical_submission_size(&tx) > crate::MAX_CANONICAL_TRANSACTION_BYTES
    {
        return Err(QueryError::InvalidTransaction(format!(
            "canonical transaction exceeds {} bytes",
            crate::MAX_CANONICAL_TRANSACTION_BYTES,
        )));
    }

    let tx_oneof = match tx {
        Transaction::Kernel(tx) => {
            let mut bytes = vec![0_u8; hellas_kernel::Tx::MAX_ENCODED_SIZE];
            let written = tx.write_to(&mut bytes);
            bytes.truncate(written);
            submit_tx_request::Tx::KernelTx(bytes)
        }
    };
    Ok(SubmitTxRequest { tx: Some(tx_oneof) })
}

fn submit_tx_outcome_from_proto(value: i32) -> Result<DomainSubmitTxOutcome, QueryError> {
    match SubmitTxOutcome::try_from(value) {
        Ok(SubmitTxOutcome::Enqueued) => Ok(DomainSubmitTxOutcome::Enqueued),
        Ok(SubmitTxOutcome::Duplicate) => Ok(DomainSubmitTxOutcome::Duplicate),
        Ok(SubmitTxOutcome::Full) => Ok(DomainSubmitTxOutcome::Full),
        Ok(SubmitTxOutcome::ValidationRejected) => Ok(DomainSubmitTxOutcome::ValidationRejected),
        Ok(SubmitTxOutcome::Unspecified) => Err(QueryError::Remote(
            "submit response contained an unspecified outcome".to_string(),
        )),
        Err(_) => Err(QueryError::Remote(format!(
            "submit response contained unknown outcome {value}",
        ))),
    }
}

#[cfg(test)]
mod tests;
