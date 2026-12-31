use crate::domain::{Digest, ObjectId, SettlementKey, Transaction};
use crate::{
    ConsensusInfo, FinalizedBlock, FinalizedBlockQuery, LatestBlock, LightClient, ObjectSnapshot,
    QueryError, Verified,
};
use hellas_kernel::Encode as _;
use hellas_rpc::{
    SubmitTxOutcome as DomainSubmitTxOutcome,
    observe::{LEVEL, TARGET, Timing},
    pb::{chain::*, services::light_client::LightClientClientImpl},
};
use hellas_wire::mux::MuxTransport;
use std::sync::{Arc, Mutex, MutexGuard};

mod finalized;
mod objects;
mod read;
mod wait;

use read::ReadClient;
use wait::{Limits, within};

pub use finalized::FinalizedBlocks;

pub use objects::TrustedReader;

struct TransportSlot {
    transport: MuxTransport,
    generation: u64,
}

/// The WebSocket carrier to one endpoint. Servers close idle and long-lived
/// connections; the next call after a close opens a fresh one, so a close is
/// never a failed request. Nor is a closing server's refusal of a call it
/// never ran: the call is made once more on a fresh carrier.
struct Connection {
    address: String,
    transport: Mutex<TransportSlot>,
    limits: Limits,
    standing: Mutex<Standing>,
}

/// What this source's answers have shown about it.
#[derive(Default)]
struct Standing {
    faulty: bool,
    refusing: [Option<wait::Instant>; 2],
    carrier_errors: u64,
    last_carrier_error_gen: Option<u64>,
}

/// The two heights a source reports. Execution trails finality, so a source
/// can have a finalized block and no applied state yet.
#[derive(Clone, Copy)]
enum Tip {
    Finalized,
    Applied,
}

impl Connection {
    async fn open_with_limits(address: String, limits: Limits) -> Result<Self, QueryError> {
        let transport = connect_transport(&address).await?;
        Ok(Self {
            address,
            transport: Mutex::new(TransportSlot {
                transport,
                generation: 0,
            }),
            limits,
            standing: Mutex::default(),
        })
    }

    fn slot(&self) -> MutexGuard<'_, TransportSlot> {
        self.transport
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn standing(&self) -> MutexGuard<'_, Standing> {
        self.standing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn blame(&self) {
        self.standing().faulty = true;
    }

    fn faulty(&self) -> bool {
        self.standing().faulty
    }

    fn carrier_errors(&self) -> u64 {
        self.standing().carrier_errors
    }

    fn record_carrier_error(&self, generation: u64) {
        let mut standing = self.standing();
        standing.carrier_errors += 1;
        standing.last_carrier_error_gen = standing.last_carrier_error_gen.max(Some(generation));
    }

    /// Whether a closed-carrier read error happened since `before` that still
    /// applies to the current carrier generation.
    fn carrier_failed_since(&self, before: u64) -> bool {
        let standing = self.standing();
        if standing.carrier_errors == before {
            return false;
        }
        let slot = self.slot();
        slot.transport.is_closed()
            || standing
                .last_carrier_error_gen
                .is_some_and(|generation| generation >= slot.generation)
    }

    /// Judge the source by one reply about `tip`, once the reply is verified.
    fn judge<T>(
        &self,
        tip: Tip,
        latest: bool,
        lag_limit: std::time::Duration,
        reply: &Result<T, QueryError>,
    ) {
        let mut standing = self.standing();
        let since = &mut standing.refusing[tip as usize];
        match reply {
            Err(QueryError::Remote(_)) => standing.faulty = true,
            _ if !latest => {}
            Ok(_) => *since = None,
            Err(QueryError::StateUnavailable(_) | QueryError::NotYetApplied) => {
                let now = wait::now();
                let since = *since.get_or_insert(now);
                standing.faulty |= now.duration_since(since) >= lag_limit;
            }
            Err(_) => {}
        }
    }

    #[cfg(any(all(test, feature = "validator"), feature = "test-support"))]
    fn current(&self) -> MuxTransport {
        self.slot().transport.clone()
    }

    /// A client on the live carrier, reconnecting if the server closed it,
    /// together with the carrier handle and generation selected.
    async fn client_and_carrier(
        &self,
    ) -> Result<(MuxTransport, u64, LightClientClientImpl<MuxTransport>), QueryError> {
        let (current, generation) = {
            let slot = self.slot();
            (slot.transport.clone(), slot.generation)
        };
        if !current.is_closed() {
            return Ok((
                current.clone(),
                generation,
                LightClientClientImpl::new(current),
            ));
        }
        let fresh = match connect_transport(&self.address).await {
            Ok(fresh) => fresh,
            Err(error) => {
                self.record_carrier_error(generation);
                return Err(error);
            }
        };
        let mut slot = self.slot();
        if slot.transport.is_closed() {
            slot.transport = fresh;
            slot.generation += 1;
        }
        let carrier = slot.transport.clone();
        let generation = slot.generation;
        Ok((
            carrier.clone(),
            generation,
            LightClientClientImpl::new(carrier),
        ))
    }

    async fn client(&self) -> Result<LightClientClientImpl<MuxTransport>, QueryError> {
        Ok(self.client_and_carrier().await?.2)
    }

    async fn read<T, F>(&self, read: impl FnMut(ReadClient) -> F) -> Result<T, QueryError>
    where
        F: Future<Output = Result<T, QueryError>>,
    {
        self.read_within(self.limits.read, read).await
    }

    /// Run `read` on the live carrier (retrying once on a fresh carrier if the
    /// server's mux refused before dispatch), giving each run at most `limit`.
    async fn read_within<T, F>(
        &self,
        limit: std::time::Duration,
        mut read: impl FnMut(ReadClient) -> F,
    ) -> Result<T, QueryError>
    where
        F: Future<Output = Result<T, QueryError>>,
    {
        for attempt in 0..2 {
            let (carrier, generation, client) = self.client_and_carrier().await?;
            let reply = within(limit, read(ReadClient::new(client)))
                .await
                .unwrap_or_else(|| {
                    self.blame();
                    Err(QueryError::StateUnavailable(format!(
                        "the source did not answer within {limit:?}"
                    )))
                });
            match reply {
                Err(QueryError::Refused(_)) if attempt == 0 => continue,
                result => {
                    if result.is_err() && carrier.is_closed() {
                        self.record_carrier_error(generation);
                    }
                    return result;
                }
            }
        }
        unreachable!()
    }

    /// Submit `tx` once, and once more on a fresh carrier if the server's
    /// mux refused the stream: a refused submission never reached the
    /// validator. The submission is the only RPC, so nothing else repeats.
    async fn submit(&self, tx: Transaction) -> Result<DomainSubmitTxOutcome, QueryError> {
        let limit = self.limits.submit;
        let sent = async {
            match submit_over(&self.client().await?, tx.clone()).await {
                Err(QueryError::Refused(_)) => submit_over(&self.client().await?, tx).await,
                result => result,
            }
        };
        within(limit, sent).await.unwrap_or_else(|| {
            self.blame();
            Err(QueryError::SubmitTimeout(limit))
        })
    }
}

/// Wire-backed light client that connects to a remote validator or relay.
#[derive(Clone)]
pub struct RemoteLightClient {
    sources: Arc<Sources>,
    validators: Arc<[String]>,
    proof_verifier: std::sync::Arc<crate::proof_verify::ProofVerifier>,
    /// Optional per-source cap for reads and latest-state lag on this handle.
    source_budget: Option<std::time::Duration>,
}

/// Whether this build can open a chain connection: always on wasm, and on a
/// native target only with the `client` feature. Without it,
/// [`RemoteLightClient::connect`] fails at run time, so a native consumer
/// asserts this at compile time instead of shipping a client that cannot dial.
pub const CAN_CONNECT: bool = cfg!(any(target_family = "wasm", feature = "client"));

impl RemoteLightClient {
    pub(crate) fn pinned_network(&self) -> hellas_kernel::NetworkId {
        self.proof_verifier.network()
    }

    /// Connect to a WebSocket endpoint.
    pub async fn connect(
        addr: impl Into<String>,
        proof_verifier: std::sync::Arc<crate::proof_verify::ProofVerifier>,
    ) -> Result<Self, QueryError> {
        Self::connect_with_limits(addr.into(), Limits::default(), proof_verifier).await
    }

    async fn connect_with_limits(
        addr: String,
        limits: Limits,
        proof_verifier: std::sync::Arc<crate::proof_verify::ProofVerifier>,
    ) -> Result<Self, QueryError> {
        Ok(Self {
            sources: Arc::new(Sources {
                active: Mutex::new(ActiveSource {
                    connection: Arc::new(Connection::open_with_limits(addr, limits).await?),
                    search: Search::Idle,
                    finalized: 0,
                    applied: 0,
                    distrusted: Default::default(),
                    excluded: Default::default(),
                }),
                changed: Default::default(),
                excluded_changed: Default::default(),
            }),
            validators: Arc::default(),
            proof_verifier,
            source_budget: None,
        })
    }

    /// Return a handle sharing the same sources whose reads and latest-state
    /// lag are capped at `budget` (never exceeding the connection's limits).
    pub fn with_source_budget(&self, budget: std::time::Duration) -> Self {
        let mut copy = self.clone();
        copy.source_budget = Some(copy.source_budget.map_or(budget, |prev| prev.min(budget)));
        copy
    }

    /// Whether another configured validator route exists besides the active source.
    pub fn has_alternate_validators(&self) -> bool {
        let current = self.sources.connection();
        self.validators.iter().any(|addr| addr != &current.address)
    }

    fn cap(&self, limit: std::time::Duration) -> std::time::Duration {
        self.source_budget.map_or(limit, |b| limit.min(b))
    }

    fn read_limit(&self, connection: &Connection) -> std::time::Duration {
        self.cap(connection.limits.read)
    }

    fn lag_limit(&self, connection: &Connection) -> std::time::Duration {
        self.cap(connection.limits.lag)
    }

    /// Subscribe to the consensus activity stream.
    ///
    /// A server-streaming call is open once its request is written, so a
    /// refusal arrives as the open's error, the stream's first item, or its
    /// end. Before any event, that is a refused open, and the subscription
    /// is made once more on a fresh carrier; a second refusal is returned.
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
        // Opened on the live carrier directly, not through `Connection::read`:
        // the one retry below covers a refused open and a refused first item
        // alike, so the subscription is made at most twice.
        let subscribe = move |source: Arc<Connection>, request: SubscribeActivityRequest| async move {
            source
                .client()
                .await?
                .subscribe_activity(request)
                .await
                .map_err(QueryError::from)
        };
        let mut may_retry = true;
        let mut call = Some(match subscribe(source.clone(), request.clone()).await {
            Err(QueryError::Refused(_)) => {
                may_retry = false;
                subscribe(source.clone(), request.clone()).await?
            }
            result => result?,
        });
        Ok(async_stream::try_stream! {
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

#[derive(Default)]
enum Search {
    #[default]
    Idle,
    /// Active subscription-only searchers; clears to `Idle` when the last exits.
    Subscription(usize),
    /// Pinned by a fault or read handoff until a replacement is installed.
    Pinned,
}

struct ActiveSource {
    connection: Arc<Connection>,
    search: Search,
    finalized: u64,
    applied: u64,
    /// Routes abandoned for a fault. They are tried again after the others.
    distrusted: std::collections::BTreeSet<String>,
    /// Routes excluded by in-flight `FinalizedBlocks::read` failovers while
    /// untried routes remain.
    excluded: std::collections::BTreeMap<String, usize>,
}

impl ActiveSource {
    fn floor(&self) -> u64 {
        self.finalized.max(self.applied)
    }

    fn seeking(&self) -> bool {
        !matches!(self.search, Search::Idle)
    }

    fn is_excluded(&self, validators: &[String], address: &str) -> bool {
        self.excluded.contains_key(address)
            && validators.iter().any(|v| !self.excluded.contains_key(v))
    }
}

/// The source of one read, and what was verified when it was sent. A reply
/// overtaken by a newer one is late, not wrong: only a reply behind these
/// heights shows that its source went backwards.
struct Asked {
    source: Arc<Connection>,
    finalized: u64,
    applied: u64,
    carrier_errors: u64,
}

struct Sources {
    active: Mutex<ActiveSource>,
    changed: event_listener::Event,
    excluded_changed: event_listener::Event,
}

/// RAII guard for a watcher's subscription-only replacement search.
struct SubscriptionSearchGuard {
    sources: Arc<Sources>,
    source: Arc<Connection>,
}

impl Drop for SubscriptionSearchGuard {
    fn drop(&mut self) {
        let mut active = self.sources.active();
        if !Arc::ptr_eq(&self.source, &active.connection) {
            return;
        }
        if let Search::Subscription(count) = active.search {
            active.search = if count > 1 {
                Search::Subscription(count - 1)
            } else if self.source.faulty() {
                Search::Pinned
            } else {
                self.sources.changed.notify(usize::MAX);
                Search::Idle
            };
        }
    }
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

    fn ask(&self) -> Asked {
        let active = self.active();
        let source = active.connection.clone();
        let carrier_errors = source.carrier_errors();
        Asked {
            source,
            finalized: active.finalized,
            applied: active.applied,
            carrier_errors,
        }
    }

    /// Pin a replacement search on `source`, unless it was already replaced.
    fn seek(&self, source: &Arc<Connection>) -> bool {
        let mut active = self.active();
        if !Arc::ptr_eq(source, &active.connection) {
            return false;
        }
        if source.faulty() {
            active.distrusted.insert(source.address.clone());
        }
        let was_seeking = active.seeking();
        active.search = Search::Pinned;
        if !was_seeking {
            self.changed.notify(usize::MAX);
        }
        true
    }

    /// Enter a subscription-driven search on `source`; releases `seeking` when
    /// the last searcher exits if `source` is not faulty or pinned.
    fn seek_subscription(
        self: &Arc<Self>,
        source: &Arc<Connection>,
        distrust: bool,
    ) -> Option<SubscriptionSearchGuard> {
        let mut active = self.active();
        if !Arc::ptr_eq(source, &active.connection) {
            return None;
        }
        if source.faulty() || distrust {
            active.distrusted.insert(source.address.clone());
        }
        let was_seeking = active.seeking();
        active.search = if source.faulty() {
            Search::Pinned
        } else {
            match active.search {
                Search::Idle => Search::Subscription(1),
                Search::Subscription(n) => Search::Subscription(n + 1),
                Search::Pinned => Search::Pinned,
            }
        };
        if !was_seeking {
            self.changed.notify(usize::MAX);
        }
        Some(SubscriptionSearchGuard {
            sources: Arc::clone(self),
            source: Arc::clone(source),
        })
    }

    /// Commit a reply about `tip`, already verified, at the `height` it
    /// proves. A reply about `latest` may not fall behind verified state.
    fn commit<T>(
        &self,
        asked: &Asked,
        tip: Tip,
        latest: bool,
        lag_limit: std::time::Duration,
        reply: Result<Option<T>, QueryError>,
        height: impl FnOnce(&T) -> u64,
    ) -> Result<Option<T>, QueryError> {
        let carrier_died = reply.is_err() && asked.source.carrier_errors() != asked.carrier_errors;
        if !carrier_died {
            asked.source.judge(tip, latest, lag_limit, &reply);
        }
        let reply = reply?;
        let height = reply.as_ref().map(height);
        let mut active = self.verified(&asked.source)?;
        let (before, known) = match tip {
            // An applied block is finalized, so a latest finalized reply may
            // not fall behind either verified height.
            Tip::Finalized => (asked.finalized.max(asked.applied), active.floor()),
            Tip::Applied => (asked.applied, active.applied),
        };
        let reached = height.unwrap_or(0);
        if latest && reached < known {
            if reached < before {
                asked.source.blame();
            }
            return Err(QueryError::StateUnavailable(match height {
                Some(height) => format!("remote tip {height} is behind verified height {known}"),
                None => format!("the remote reports no state after verified height {known}"),
            }));
        }
        match tip {
            Tip::Finalized => active.finalized = reached.max(active.finalized),
            // Only its latest applied block says how far a source has executed.
            Tip::Applied if latest => active.applied = reached.max(active.applied),
            Tip::Applied => {}
        }
        Ok(reply)
    }

    /// A proof and a handoff commit under this same lock. Once the old source
    /// fails, its in-flight replies cannot change the floor for its replacement.
    fn verified(
        &self,
        source: &Arc<Connection>,
    ) -> Result<MutexGuard<'_, ActiveSource>, QueryError> {
        let active = self.active();
        if active.seeking() || !Arc::ptr_eq(source, &active.connection) {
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
            if active.seeking() != seeking || !Arc::ptr_eq(source, &active.connection) {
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
        // Native dials carry the same bound in hellas-wire.
        let limit = Limits::default().dial;
        within(limit, hellas_wire::ws::wasm::connect(addr))
            .await
            .ok_or(QueryError::ConnectTimeout(limit))?
            .map_err(|error| QueryError::Connect(error.to_string()))
    }
    #[cfg(all(not(target_family = "wasm"), feature = "client"))]
    {
        hellas_wire::ws::connect(addr)
            .await
            .map_err(|error| match error {
                hellas_wire::ws::WsError::ConnectTimeout(limit) => {
                    QueryError::ConnectTimeout(limit)
                }
                other => QueryError::Connect(other.to_string()),
            })
    }
    #[cfg(all(not(target_family = "wasm"), not(feature = "client")))]
    {
        let _ = addr;
        Err(QueryError::Connect(
            "hellas-chain was built without its `client` feature, which native chain connections need".to_string(),
        ))
    }
}

impl RemoteLightClient {
    async fn read<T, F>(&self, read: impl FnMut(ReadClient) -> F) -> Result<T, QueryError>
    where
        F: Future<Output = Result<T, QueryError>>,
    {
        let connection = self.sources.connection();
        connection
            .read_within(self.read_limit(&connection), read)
            .await
    }

    async fn fetch_block(
        &self,
        tip: Tip,
        query: FinalizedBlockQuery,
    ) -> Result<Option<FinalizedBlock>, QueryError> {
        let asked = self.sources.ask();
        let response = asked
            .source
            .read_within(self.read_limit(&asked.source), |client| async move {
                let req = finalized_block_query_to_proto(query);
                match tip {
                    Tip::Finalized => client.get_finalized_block(req).await,
                    Tip::Applied => client.get_applied_finalized_block(req).await,
                }
                .map_err(QueryError::from)
            })
            .await;
        self.sources.commit(
            &asked,
            tip,
            matches!(query, FinalizedBlockQuery::Latest),
            self.lag_limit(&asked.source),
            response.and_then(|r| certified_block(r, query, &self.proof_verifier)),
            |block| block.snapshot.height,
        )
    }

    /// Completes once the current carrier has ended.
    #[cfg(any(all(test, feature = "validator"), feature = "test-support"))]
    pub async fn carrier_closed(&self) {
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
            let asked = this.sources.ask();
            // The tip and the block that authenticates it are one read: a
            // refusal of either repeats both on a fresh carrier. Verification
            // runs after the RPCs return so a carrier disconnect is never
            // confused with a corrupt proof.
            let fetched = asked
                .source
                .read_within(this.read_limit(&asked.source), |client| async move {
                    let response = client
                        .get_latest_block(GetLatestBlockRequest {})
                        .await
                        .map_err(QueryError::from)?;
                    let Some(snapshot) = response.latest else {
                        return Ok(None);
                    };
                    let snapshot = latest_block_from_proto(snapshot)?;
                    let block = client
                        .get_finalized_block(finalized_block_query_to_proto(
                            FinalizedBlockQuery::Payload(snapshot.payload),
                        ))
                        .await
                        .map_err(QueryError::from)?;
                    Ok(Some((snapshot, block)))
                })
                .await;
            let latest = fetched.and_then(|fetched| {
                fetched
                    .map(|(snapshot, response)| {
                        verify_snapshot_block(snapshot, response, &verifier)
                    })
                    .transpose()
            });
            this.sources.commit(
                &asked,
                Tip::Finalized,
                true,
                this.lag_limit(&asked.source),
                latest,
                |latest| latest.height,
            )
        }
    }

    fn get_finalized_block(
        &self,
        query: FinalizedBlockQuery,
    ) -> impl Future<Output = Result<Option<FinalizedBlock>, QueryError>> + Send {
        let this = self.clone();
        async move { this.fetch_block(Tip::Finalized, query).await }
    }

    fn get_applied_finalized_block(
        &self,
        query: FinalizedBlockQuery,
    ) -> impl Future<Output = Result<Option<FinalizedBlock>, QueryError>> + Send {
        let this = self.clone();
        async move { this.fetch_block(Tip::Applied, query).await }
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

fn verify_snapshot_block(
    snapshot: LatestBlock,
    response: GetFinalizedBlockResponse,
    verifier: &crate::proof_verify::ProofVerifier,
) -> Result<LatestBlock, QueryError> {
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
    if block.snapshot != snapshot {
        return Err(QueryError::Remote(
            "listing snapshot differs from certified block".into(),
        ));
    }
    Ok(snapshot)
}

/// The block a reply carries, once its certificate answers `query`.
fn certified_block(
    response: GetFinalizedBlockResponse,
    query: FinalizedBlockQuery,
    verifier: &crate::proof_verify::ProofVerifier,
) -> Result<Option<FinalizedBlock>, QueryError> {
    let block = response.block.map(finalized_block_from_proto).transpose()?;
    if let Some(block) = &block {
        verifier
            .verify_finalized(block.clone(), crate::proof_verify::ProofQuery::Block(query))
            .map_err(|error| QueryError::Remote(error.to_string()))?;
    }
    Ok(block)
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
