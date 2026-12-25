//! Untrusted WebSocket transport around the harness's real finalized state.
use super::*;
use hellas_chain::domain::Transaction;
use hellas_chain::{ConsensusInfo, FinalizedBlock, FinalizedBlockQuery, LatestBlock, QueryError};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

#[derive(Clone)]
pub(super) struct Source {
    pub local: hellas_chain::rpc::LocalLightClient,
    pub unavailable: Arc<AtomicBool>,
    pub tips_unavailable: Arc<AtomicBool>,
    tip_refusals: Arc<tokio::sync::Semaphore>,
    certified_tip_reads: tokio::sync::watch::Sender<u64>,
    pub attempts: Arc<AtomicUsize>,
    pub close_submitted: Arc<tokio::sync::Notify>,
    archive_replay: Arc<AtomicU64>,
    applied_replay: Arc<AtomicU64>,
    pub forged: Arc<AtomicBool>,
    pub connections: Arc<AtomicUsize>,
    /// Latency injected into source selection only.
    pub delay: std::time::Duration,
    observation_gate: Arc<std::sync::Mutex<Option<ObservationGate>>>,
}

impl Source {
    async fn finalized(
        &self,
        query: FinalizedBlockQuery,
    ) -> Result<Option<FinalizedBlock>, QueryError> {
        if self.tips_unavailable.load(Ordering::SeqCst) {
            self.tip_refusals.add_permits(1);
            return Err(QueryError::Remote("injected RPC Unavailable".into()));
        }
        let height = self.archive_replay.load(Ordering::SeqCst);
        let query = if height > 0 && query == FinalizedBlockQuery::Latest {
            FinalizedBlockQuery::Height(height)
        } else {
            query
        };
        let mut block = self.local.get_finalized_block(query).await?;
        if self.forged.load(Ordering::SeqCst)
            && let Some(block) = &mut block
        {
            block.snapshot.finalization[0] ^= 1;
        }
        Ok(block)
    }
}

// A retained opener takes one proof read to select its channel, one for its
// completed setup, then one for the channel's initial observation; the gate
// holds every read from the third on.
#[derive(Clone)]
struct ObservationGate {
    reads: Arc<AtomicUsize>,
    first_blocked: Arc<AtomicUsize>,
    entered: Arc<tokio::sync::Semaphore>,
    release: Arc<tokio::sync::Semaphore>,
}

macro_rules! forward {
    ($name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty) => {
        async fn $name(&self, $($arg: $ty),*) -> Result<$out, QueryError> { self.local.$name($($arg),*).await }
    };
}
impl hellas_chain::LightClient for Source {
    forward!(
        get_plain_objects(
            request: hellas_rpc::pb::chain::GetObjectProofsRequest,
        ) -> hellas_rpc::pb::chain::GetObjectsResponse
    );
    forward!(
        get_objects(
            keys: Vec<hellas_chain::domain::ObjectKey>,
        ) -> Option<hellas_chain::Verified<hellas_chain::ObjectSnapshot>>
    );
    forward!(
        get_holdings(
            owner: hellas_chain::domain::SettlementKey,
            after: Option<hellas_chain::domain::ObjectKey>,
        ) -> Option<hellas_chain::Verified<hellas_chain::ObjectSnapshot>>
    );
    forward!(get_finalization(payload: hellas_chain::domain::Digest) -> Option<Vec<u8>>);
    async fn submit_tx(
        &self,
        tx: Transaction,
    ) -> Result<hellas_chain::SubmitTxOutcome, QueryError> {
        let start = matches!(&tx, Transaction::Kernel(hellas_kernel::Tx::Move { action })
            if matches!(action.action, hellas_kernel::ChannelAction::Start { .. }));
        let outcome = self.local.submit_tx(tx).await?;
        if start && outcome == hellas_chain::SubmitTxOutcome::Enqueued {
            self.close_submitted.notify_one();
        }
        Ok(outcome)
    }
    forward!(get_validators() -> Vec<String>);
    async fn get_consensus_info(&self) -> Result<ConsensusInfo, QueryError> {
        hellas_channel::test_support::context()
            .sleep(self.delay)
            .await;
        self.local.get_consensus_info().await
    }
    async fn get_latest_block(&self) -> Result<Option<LatestBlock>, QueryError> {
        Ok(self
            .finalized(FinalizedBlockQuery::Latest)
            .await?
            .map(|block| block.snapshot))
    }
    async fn get_finalized_block(
        &self,
        query: FinalizedBlockQuery,
    ) -> Result<Option<FinalizedBlock>, QueryError> {
        let block = self.finalized(query).await?;
        if query == FinalizedBlockQuery::Latest
            && let Some(block) = &block
        {
            let _ = self.certified_tip_reads.send(block.snapshot.height);
        }
        Ok(block)
    }
    async fn get_applied_finalized_block(
        &self,
        query: FinalizedBlockQuery,
    ) -> Result<Option<FinalizedBlock>, QueryError> {
        if self.tips_unavailable.load(Ordering::SeqCst) {
            self.tip_refusals.add_permits(1);
            return Err(QueryError::Remote("injected RPC Unavailable".into()));
        }
        let latest = query == FinalizedBlockQuery::Latest;
        let height = self.applied_replay.load(Ordering::SeqCst);
        let query = if height > 0 && latest {
            FinalizedBlockQuery::Height(height)
        } else {
            query
        };
        let mut block = self.local.get_applied_finalized_block(query).await?;
        if self.forged.load(Ordering::SeqCst)
            && let Some(block) = &mut block
        {
            block.snapshot.finalization[0] ^= 1;
        }
        // A certified tip is read from applied state, so a buyer judging its
        // terms reads here.
        if latest && let Some(block) = &block {
            let _ = self.certified_tip_reads.send(block.snapshot.height);
        }
        Ok(block)
    }
    async fn get_object_proofs(
        &self,
        request: hellas_rpc::pb::chain::GetObjectProofsRequest,
    ) -> Result<hellas_rpc::pb::chain::GetObjectProofsResponse, QueryError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let gate = self.observation_gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            let read = gate.reads.fetch_add(1, Ordering::SeqCst) + 1;
            if read >= 3 {
                let _ = gate.first_blocked.compare_exchange(
                    0,
                    read,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                gate.entered.add_permits(1);
                let _ = gate.release.acquire().await;
            }
        }
        if self.unavailable.load(Ordering::SeqCst) {
            // Before the owner index has applied its first block, a holdings
            // request succeeds with no snapshot.
            if request.owner.is_some() {
                return Ok(Default::default());
            }
            return Err(QueryError::StateUnavailable(
                "injected transient proof read".into(),
            ));
        }
        let mut response = self.local.get_object_proofs(request).await?;
        if self.forged.load(Ordering::SeqCst) {
            response
                .block
                .as_mut()
                .unwrap()
                .snapshot
                .as_mut()
                .unwrap()
                .finalization[0] ^= 1;
        }
        Ok(response)
    }
}

/// Counts a connection as served until its serve ends or is cancelled.
struct Serving(tokio::sync::watch::Sender<usize>);
impl Serving {
    fn enter(count: tokio::sync::watch::Sender<usize>) -> Self {
        count.send_modify(|count| *count += 1);
        Self(count)
    }
}
impl Drop for Serving {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

/// Source selection that gives up `budget` from now.
pub(super) async fn connect_within(
    config: &WorkConfig,
    budget: std::time::Duration,
    min_height: u64,
) -> Result<hellas_chain::client::RemoteLightClient, QueryError> {
    use commonware_runtime::Clock as _;
    let context = hellas_channel::test_support::context();
    hellas_sdk::client_chain::connect_at(config, &context, context.current() + budget, min_height)
        .await
}

pub(super) struct Relays {
    pub source: Source,
    pub urls: Vec<String>,
    disconnect: tokio::sync::watch::Sender<u64>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    closing: hellas_chain::test_support::closing::Closing,
    /// Connections accepted so far, and connections still being served.
    accepted: tokio::sync::watch::Sender<usize>,
    serving: tokio::sync::watch::Sender<usize>,
}
impl Relays {
    pub async fn start(devnet: &Devnet) -> Self {
        Self::start_at(devnet, 0, std::time::Duration::ZERO).await
    }

    /// A relay group with its applied state at `replay` and complete archive. It takes `delay`
    /// before reporting its consensus identity, so a test can put a fast
    /// stale group beside a slower current one.
    pub async fn start_at(devnet: &Devnet, replay: u64, delay: std::time::Duration) -> Self {
        let source = Source {
            local: devnet.validator_light_client(0),
            unavailable: Arc::new(AtomicBool::new(false)),
            tips_unavailable: Arc::new(AtomicBool::new(false)),
            tip_refusals: Arc::new(tokio::sync::Semaphore::new(0)),
            certified_tip_reads: tokio::sync::watch::channel(0).0,
            attempts: Arc::new(AtomicUsize::new(0)),
            close_submitted: Default::default(),
            archive_replay: Arc::new(AtomicU64::new(0)),
            applied_replay: Arc::new(AtomicU64::new(replay)),
            forged: Arc::new(AtomicBool::new(false)),
            connections: Arc::new(AtomicUsize::new(0)),
            delay,
            observation_gate: Default::default(),
        };
        let (disconnect, _) = tokio::sync::watch::channel(0);
        let closing = hellas_chain::test_support::closing::Closing::default();
        let accepted = tokio::sync::watch::channel(0).0;
        let serving = tokio::sync::watch::channel(0).0;
        let mut urls = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            urls.push(format!("ws://{}", listener.local_addr().unwrap()));
            let service = hellas_chain::LightClientRpc::new(
                source.clone(),
                devnet.validator_activity(0),
                hellas_channel::test_support::context(),
            );
            let source = source.clone();
            let disconnect = disconnect.clone();
            let (closing, accepted_count, serving) =
                (closing.clone(), accepted.clone(), serving.clone());
            let mut stop = disconnect.subscribe();
            tasks.push(tokio::spawn(async move {
                let mut connections = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        _ = stop.changed() => {
                            if *stop.borrow() == u64::MAX { connections.shutdown().await; break; }
                        }
                        accepted = listener.accept() => {
                            let (stream, _) = accepted.unwrap();
                            source.connections.fetch_add(1, Ordering::SeqCst);
                            accepted_count.send_modify(|count| *count += 1);
                            let service = service.clone();
                            let mut disconnect = disconnect.subscribe();
                            let (closing, serving) = (closing.clone(), serving.clone());
                            connections.spawn(async move {
                                let serve = async {
                                    let ws = tokio_tungstenite::accept_async_with_config(stream, Some(hellas_wire::ws::websocket_config())).await.unwrap();
                                    let transport = closing.wrap(hellas_wire::ws::accept_upgraded(ws, None).unwrap());
                                    let _serving = Serving::enter(serving);
                                    let _ = hellas_chain::serve_light_client_transport(transport, service).await;
                                };
                                tokio::select! { () = serve => {}, _ = disconnect.changed() => {} }
                            });
                        }
                        _ = connections.join_next(), if !connections.is_empty() => {},
                    }
                }
            }));
        }
        Self {
            source,
            urls,
            disconnect,
            tasks,
            closing,
            accepted,
            serving,
        }
    }
    /// Every connection stops accepting calls, as a relay tearing down does,
    /// while a stream of its own keeps each carrier up until
    /// [`Relays::release`]. Returns once no connection is still serving.
    pub async fn stop_accepting(&self) {
        self.closing.close();
        let mut serving = self.serving.subscribe();
        serving.wait_for(|count| *count == 0).await.unwrap();
    }
    /// Let the carriers held open by [`Relays::stop_accepting`] end.
    pub fn release(&self) {
        self.closing.release();
    }
    /// Completes once more than `count` connections have been accepted.
    pub async fn accepted_more_than(&self, count: usize) {
        let mut accepted = self.accepted.subscribe();
        accepted
            .wait_for(|accepted| *accepted > count)
            .await
            .unwrap();
    }
    pub fn accepted(&self) -> usize {
        *self.accepted.borrow()
    }
    pub async fn shutdown(&mut self) {
        self.closing.release();
        self.disconnect.send_replace(u64::MAX);
        for task in self.tasks.drain(..) {
            task.await.unwrap();
        }
    }
    pub fn disconnect(&self) {
        self.disconnect.send_modify(|generation| *generation += 1);
    }
}
impl Drop for Relays {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Source selection must agree with the caller's own height guard.
///
/// A peer that authenticates promptly but is behind the retained journal is
/// refused, because the caller's guard would reject its state anyway and a
/// reconnect policy that keeps choosing it never recovers while healthy peers
/// sit configured beside it. The same peers are selected once they can serve
/// the floor.
pub(super) async fn stale_source_selection(runtime: commonware_runtime::tokio::Context) {
    let root = tempfile::tempdir().unwrap();
    let mut devnet = Devnet::start(
        runtime,
        DevnetConfig {
            name: "sdk_source_floor",
            owners: vec![CLIENT_OWNER],
            full_nodes: 0,
        },
    )
    .await;
    devnet.seal().await;
    devnet.seal().await;
    let mut relays = Relays::start(&devnet).await;
    let mut config = work_config(&devnet, root.path().join("journal"));
    config.chain = config.chain.with_validators(relays.urls.clone()).unwrap();
    let tip = devnet.height();
    assert!(tip > 1, "the fixture finalizes more than one block");
    let behind = tip - 1;
    // Each archive has the tip, but every executor is still a block behind.
    relays.source.applied_replay.store(behind, Ordering::SeqCst);
    assert!(
        matches!(
            connect_within(&config, Duration::from_millis(300), tip).await,
            Err(QueryError::ReadUnavailableTimeout { .. })
        ),
        "a responsive source below the journal height is not selected"
    );
    let selected = connect_within(&config, Duration::from_secs(5), behind)
        .await
        .expect("a source that serves the journal height is selected");
    assert_eq!(
        selected.get_latest_block().await.unwrap().unwrap().height,
        tip
    );
    assert_eq!(
        selected
            .get_applied_finalized_block(FinalizedBlockQuery::Latest)
            .await
            .unwrap()
            .unwrap()
            .snapshot
            .height,
        behind
    );
    relays.source.applied_replay.store(0, Ordering::SeqCst);
    let current = connect_within(&config, Duration::from_secs(5), tip)
        .await
        .expect("the same sources serve the current tip");
    assert_eq!(
        current.get_latest_block().await.unwrap().unwrap().height,
        tip
    );
    relays.shutdown().await;
    devnet.shutdown().await;
}

#[test]
fn finalized_waits_share_a_replacement_at_the_last_verified_height() {
    run(|runtime| async move {
        let root = tempfile::tempdir().unwrap();
        let mut devnet = Devnet::start(
            runtime,
            DevnetConfig {
                name: "sdk_subscription",
                owners: vec![],
                full_nodes: 0,
            },
        )
        .await;
        devnet.seal().await;
        let mut first = Relays::start(&devnet).await;
        let mut behind = Relays::start(&devnet).await;
        let mut current = Relays::start(&devnet).await;
        behind.source.tips_unavailable.store(true, Ordering::SeqCst);
        current
            .source
            .tips_unavailable
            .store(true, Ordering::SeqCst);
        // One route accepts TCP but never completes the WebSocket handshake.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = work_config(&devnet, root.path().join("journal"));
        config.chain = config
            .chain
            .with_validators(vec![
                first.urls[0].clone(),
                behind.urls[0].clone(),
                format!("ws://{}", silent.local_addr().unwrap()),
                current.urls[0].clone(),
            ])
            .unwrap();
        let client = connect_within(&config, HANG_GUARD, 0).await.unwrap();
        let reader = client.clone();
        let mut blocks = client.finalized_blocks().await.unwrap();
        let mut other = reader.finalized_blocks().await.unwrap();

        let old_height = devnet.height();
        devnet.seal().await;
        blocks.next().await.unwrap();
        other.next().await.unwrap();
        let floor = reader.get_latest_block().await.unwrap().unwrap().height;
        assert!(floor > old_height);
        behind
            .source
            .archive_replay
            .store(old_height, Ordering::SeqCst);
        behind
            .source
            .applied_replay
            .store(old_height, Ordering::SeqCst);
        behind
            .source
            .tips_unavailable
            .store(false, Ordering::SeqCst);
        current
            .source
            .tips_unavailable
            .store(false, Ordering::SeqCst);
        first.shutdown().await;

        let resumed = blocks
            .read(|| reader.get_latest_block())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resumed.height, floor);
        other.next().await.unwrap();
        devnet.seal().await;
        blocks.next().await.unwrap();
        other.next().await.unwrap();
        assert_eq!(
            reader.get_latest_block().await.unwrap().unwrap().height,
            devnet.height()
        );

        current.shutdown().await;
        behind.source.tip_refusals.forget_permits(usize::MAX);
        behind.source.tips_unavailable.store(true, Ordering::SeqCst);
        let last = blocks.next();
        tokio::pin!(last);
        tokio::select! {
            result = &mut last => panic!("dead sources woke the reader: {result:?}"),
            refused = behind.source.tip_refusals.acquire() => refused.unwrap().forget(),
        }
        let clock = hellas_channel::test_support::context();
        let stopped =
            hellas_sdk::execution::within(&clock, Some(std::time::UNIX_EPOCH), &mut last).await;
        assert!(matches!(
            stopped,
            Err(hellas_sdk::execution::RequestStopped::Deadline)
        ));
        assert!(client.needs_finalized_source());

        // A clone with no routes of its own waits for the same handoff.
        let mut passive = reader.clone().with_validators(&[]).watch_finalized();
        behind.source.archive_replay.store(0, Ordering::SeqCst);
        behind.source.applied_replay.store(0, Ordering::SeqCst);
        behind
            .source
            .tips_unavailable
            .store(false, Ordering::SeqCst);
        devnet.seal().await;
        hellas_sdk::execution::within(
            &clock,
            Some(clock.current() + Duration::from_secs(30)),
            async { tokio::try_join!(passive.next(), last) },
        )
        .await
        .expect("both waiters follow the recovered route")
        .unwrap();
        assert_eq!(
            reader.get_latest_block().await.unwrap().unwrap().height,
            devnet.height()
        );
        behind.shutdown().await;
        devnet.shutdown().await;
    });
}

/// A relay tearing a connection down stops accepting calls while the
/// connection's last stream still holds its carrier up. A finalized read that
/// reaches it then is refused: nothing ran, the carrier is ending, and a fresh
/// connection to the same relay is refused too. The read must not fail. It
/// waits for its subscription to move to another source, which happens when
/// the refusing carrier ends, and reads there.
///
/// No timer decides anything here: the relay lets its carriers end only once
/// the client has come back for a fresh connection, which it does only after
/// the refusal.
#[test]
fn a_read_refused_by_a_closing_source_moves_with_its_subscription() {
    run(|runtime| async move {
        let root = tempfile::tempdir().unwrap();
        let mut devnet = Devnet::start(
            runtime,
            DevnetConfig {
                name: "sdk_refused_read",
                owners: vec![],
                full_nodes: 0,
            },
        )
        .await;
        devnet.seal().await;
        let mut closing = Relays::start(&devnet).await;
        let mut current = Relays::start(&devnet).await;
        let mut config = work_config(&devnet, root.path().join("journal"));
        config.chain = config
            .chain
            .with_validators(vec![closing.urls[0].clone()])
            .unwrap();
        let client = connect_within(&config, HANG_GUARD, 0)
            .await
            .unwrap()
            .with_validators(&[closing.urls[0].clone(), current.urls[0].clone()]);
        let reader = client.clone();
        let mut blocks = client.finalized_blocks().await.unwrap();
        let floor = reader.get_latest_block().await.unwrap().unwrap().height;
        assert_eq!(
            current.accepted(),
            0,
            "the client starts on the closing relay"
        );

        closing.stop_accepting().await;
        let before = closing.accepted();
        let read = blocks.read(|| reader.get_latest_block());
        tokio::pin!(read);
        let came_back = async {
            closing.accepted_more_than(before).await;
            closing.release();
            std::future::pending::<()>().await
        };
        let resumed = tokio::select! {
            result = &mut read => result,
            () = came_back => unreachable!(),
        };
        let resumed = resumed
            .expect("a refused read follows its subscription to another source")
            .unwrap();
        assert!(resumed.height >= floor);
        assert!(
            current.accepted() > 0,
            "the read was answered by the other source"
        );
        assert!(!client.needs_finalized_source());
        assert_eq!(
            reader.get_latest_block().await.unwrap().unwrap().height,
            resumed.height,
            "later calls go to the new source"
        );

        closing.shutdown().await;
        current.shutdown().await;
        devnet.shutdown().await;
    });
}

#[test]
fn a_paid_open_at_height_two_succeeds_when_blocks_arrive() {
    run(|runtime| async move {
        let mut case = paid_fixture_with(runtime, None, false, async |_, _, _, _| ()).await;
        // Seal only once setup has finished so height two is still fresh at open.
        case.devnet.seal().await;
        assert_eq!(case.devnet.height(), 2);
        case.options.acceptance.min_response_wait = Duration::from_millis(1);
        let mut reads = case.relays.source.certified_tip_reads.subscribe();
        let open = PaidWorkSession::open(
            case.options,
            case.endpoint.clone(),
            client_settlement(),
            case.owner,
            SessionOpenMode::Any,
            SessionFundingOptions::default(),
        );
        tokio::pin!(open);
        tokio::select! {
            result = &mut open => panic!("open ended before the first certified read: {:?}", result.err()),
            changed = reads.changed() => changed.unwrap(),
        }
        assert_eq!(*reads.borrow(), 2);
        case.devnet
            .seal_at(case.devnet.head().timestamp() + 100)
            .await;
        case.devnet.keep_certifying();
        let mut session = include_submissions(&mut case.devnet, open).await.unwrap();
        assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
        session.shutdown().await;
        case.endpoint.close().await;
        case.provider.shutdown().await.unwrap();
        case.provider_content.close().await;
        case.relays.shutdown().await;
        case.devnet.shutdown().await;
    });
}

/// Paid startup establishes the retained journal's height floor before it
/// selects a source. A fast validator below that floor is skipped in favour
/// of a slower configured validator that is current, because recovery's own
/// reads would refuse the stale one anyway.
///
/// The setup journal is not the only retained floor: a completed setup
/// stops advancing while the channel journal it mounted keeps observing.
/// A source that satisfies the setup floor can therefore be behind the
/// channel cursor by the time the channel is mounted, and startup must
/// reselect at that cursor rather than keep the fast stale source.
pub(super) async fn paid_startup_uses_the_retained_floor(
    runtime: commonware_runtime::tokio::Context,
) {
    let mut case = paid_fixture(runtime).await;
    // Retain a complete channel journal through the real opening path.
    let mut session = sealing_while(
        &mut case.devnet,
        Duration::from_millis(100),
        PaidWorkSession::open(
            case.options.clone(),
            case.endpoint.clone(),
            client_settlement(),
            case.owner.clone(),
            SessionOpenMode::Any,
            SessionFundingOptions::default(),
        ),
    )
    .await
    .unwrap();
    let setup_id = session.setup_id();
    // The setup journal stops at the height that completed the handshake;
    // the channel journal continues to observe. Seal well past that setup
    // floor so the two retained cursors separate before the restart.
    let setup_height = case.devnet.height();
    assert!(
        setup_height < 50,
        "the setup floor stays below the stale relay's replay height",
    );
    case.devnet.seal_through(100).await;
    // The retained channel journal observes the sealed blocks.
    while session
        .with_state(|state| state.cursor().0)
        .await
        .expect("the session journal is readable")
        < 80
    {
        hellas_channel::test_support::context()
            .sleep(Duration::from_millis(20))
            .await;
    }
    session.shutdown().await;
    drop(session);

    // The fast relays are above the setup floor but below the channel
    // cursor; the current relays take longer to report their identity, so
    // selection must reject the fast ones on height, first at the setup
    // floor and then again at the mounted channel's cursor.
    let mut stale = Relays::start_at(&case.devnet, 50, Duration::ZERO).await;
    let mut current = Relays::start_at(&case.devnet, 0, Duration::from_millis(200)).await;
    let mut options = case.options.clone();
    // The configured committee is six validators: three fast stale ones
    // beside three slower current ones.
    options.config.chain = options
        .config
        .chain
        .with_validators(
            stale
                .urls
                .iter()
                .take(3)
                .chain(current.urls.iter().take(3))
                .cloned()
                .collect(),
        )
        .unwrap();
    options.timeout = Some(Duration::from_secs(30));
    let mut session = sealing_while(
        &mut case.devnet,
        Duration::from_millis(100),
        PaidWorkSession::open(
            options,
            case.endpoint.clone(),
            client_settlement(),
            case.owner.clone(),
            SessionOpenMode::Retained,
            SessionFundingOptions::default(),
        ),
    )
    .await
    .expect("startup selects a source that serves the retained journal");
    assert_eq!(session.setup_id(), setup_id);
    session.shutdown().await;
    drop(session);

    stale.shutdown().await;
    current.shutdown().await;
    case.endpoint.close().await;
    case.relays.shutdown().await;
    case.devnet.shutdown().await;
}

pub(super) async fn proofs(runtime: commonware_runtime::tokio::Context) {
    use commonware_codec::DecodeExt as _;
    use hellas_chain::{FinalizedBlockView, domain::ObjectKey};
    let root = tempfile::tempdir().unwrap();
    let foreign_runtime = commonware_runtime::Supervisor::child(&runtime, "foreign");
    let mut devnet = Devnet::start(
        runtime,
        DevnetConfig {
            name: "requester_proofs",
            owners: vec![CLIENT_OWNER],
            full_nodes: 0,
        },
    )
    .await;
    devnet.seal().await;
    let mut relays = Relays::start(&devnet).await;
    let mut config = work_config(&devnet, root.path().join("journal"));
    config.chain = config.chain.with_validators(relays.urls.clone()).unwrap();
    let client = connect_within(&config, Duration::from_secs(5), 0)
        .await
        .unwrap();
    let genesis =
        hellas_chain::test_support::devnet::genesis_coin(devnet.allocations(), CLIENT_OWNER.key());
    let missing = CoinId::from_bytes([0x65; 32]);
    let keys = vec![ObjectKey::Coin(genesis), ObjectKey::Coin(missing)];
    let first = client.get_objects(keys.clone()).await.unwrap().unwrap();
    assert!(first.coin(genesis).unwrap().is_some());
    assert!(first.coin(missing).unwrap().is_none());
    let proof_reads_before_split = relays.source.attempts.load(Ordering::SeqCst);
    let plan = hellas_sdk::coin_owner::OwnerReshape::split(
        &client,
        devnet.network(),
        CLIENT_OWNER.key().into_kernel(),
        201,
        client_settlement().party_key(),
    )
    .await
    .unwrap();
    assert!(
        relays.source.attempts.load(Ordering::SeqCst) > proof_reads_before_split,
        "funding must query authenticated owner and object proofs"
    );
    assert_eq!(
        plan.inputs().as_slice(),
        &[genesis],
        "the authenticated owner page must identify the spendable input"
    );
    assert_eq!(
        plan.outputs().as_slice()[1].value(),
        CLIENT_OWNER.balance - 201
    );
    let outputs = plan.output_ids();
    client
        .submit_tx(Transaction::Kernel(
            plan.clone()
                .authorize(CLIENT_OWNER.authorize(plan.payload_hash()))
                .unwrap(),
        ))
        .await
        .unwrap();
    devnet.seal().await;
    devnet.seal().await;
    let keys = vec![
        ObjectKey::Coin(genesis),
        ObjectKey::Coin(outputs.as_slice()[0]),
        ObjectKey::Coin(missing),
    ];
    let current = client.get_objects(keys.clone()).await.unwrap().unwrap();
    assert!(
        current.coin(genesis).unwrap().is_none(),
        "deleted input cannot be proved live by its old update"
    );
    assert!(current.coin(outputs.as_slice()[0]).unwrap().is_some());
    assert!(current.coin(missing).unwrap().is_none());
    let latest = relays
        .source
        .local
        .get_finalized_block(FinalizedBlockQuery::Latest)
        .await
        .unwrap()
        .unwrap();
    let block =
        hellas_chain::HellasBlock::decode(commonware_codec::Copying(latest.block.as_slice()))
            .unwrap();
    assert!(
        *block.sync_target().range.start() > 0,
        "exercise a real nonzero inactivity floor"
    );
    relays.source.forged.store(true, Ordering::SeqCst);
    assert!(
        matches!(
            client.get_objects(keys.clone()).await,
            Err(QueryError::Remote(_))
        ),
        "a transport cannot forge finalization"
    );
    relays.source.forged.store(false, Ordering::SeqCst);
    assert!(client.get_objects(keys.clone()).await.unwrap().is_some());
    assert!(matches!(
        client.get_objects(vec![ObjectKey::Coin(missing); 33]).await,
        Err(QueryError::InvalidTransaction(_))
    ));
    let mut foreign = Devnet::start(
        foreign_runtime,
        DevnetConfig {
            name: "foreign_committee",
            owners: vec![CLIENT_OWNER],
            full_nodes: 0,
        },
    )
    .await;
    foreign.seal().await;
    assert_ne!(
        foreign.consensus_info().threshold_identity,
        devnet.consensus_info().threshold_identity
    );
    let foreign_block = foreign
        .validator_light_client(0)
        .get_finalized_block(FinalizedBlockQuery::Latest)
        .await
        .unwrap()
        .unwrap();
    assert!(
        foreign
            .consensus_verifier()
            .verify_snapshot(&foreign_block.snapshot, &foreign_block.block)
            .is_ok()
    );
    assert!(
        devnet
            .consensus_verifier()
            .verify_snapshot(&foreign_block.snapshot, &foreign_block.block)
            .is_err(),
        "a genuinely signed non-genesis committee block is refused"
    );
    foreign.shutdown().await;
    assert!(FinalizedBlockView::decode(&latest).is_ok());
    let query = hellas_chain::work_view::WorkChannelQuery {
        edge: hellas_kernel::EdgeId::from_bytes([0; 32]),
        funding: Default::default(),
    };
    let unfloored = hellas_chain::WorkBlocks::new(client.clone())
        .work_channel_snapshot(query.clone())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        unfloored.block().height,
        latest.snapshot.height,
        "the live certified root really proves absence before applying the journal floor"
    );
    let behind = hellas_chain::WorkBlocks::new(client.clone())
        .with_min_height(latest.snapshot.height + 1)
        .work_channel_snapshot(query)
        .await;
    assert!(
        matches!(behind, Err(QueryError::StateUnavailable(_))),
        "a valid state below persisted progress cannot establish channel absence"
    );
    // One hanging relay must not discard an already verified healthy answer.
    let hanging = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut routes = config.chain.validators().to_vec();
    routes[0] = format!("ws://{}", hanging.local_addr().unwrap());
    config.chain = config.chain.with_validators(routes).unwrap();
    assert!(
        connect_within(&config, Duration::from_millis(500), 0)
            .await
            .is_ok()
    );
    drop(hanging);
    // One source makes two refusals evidence of a retry, rather than two
    // concurrent source-selection requests. Observe requests, not elapsed time.
    config.chain = config
        .chain
        .with_validators(vec![relays.urls[0].clone()])
        .unwrap();
    // Retrying is observed through the refusals below, so this deadline only
    // guards a hang; expiry is asserted separately with a 100 ms deadline.
    relays.source.tips_unavailable.store(true, Ordering::SeqCst);
    let connecting = connect_within(&config, HANG_GUARD, 0);
    tokio::pin!(connecting);
    tokio::select! {
        result = &mut connecting => panic!("source selection ended before retrying unavailable tips: {}", result.err().map_or_else(|| "unexpected success".into(), |error| error.to_string())),
        permits = relays.source.tip_refusals.acquire_many(2) => permits.unwrap().forget(),
    }
    relays
        .source
        .tips_unavailable
        .store(false, Ordering::SeqCst);
    connecting.await.unwrap();
    relays.source.tips_unavailable.store(true, Ordering::SeqCst);
    assert!(matches!(
        connect_within(&config, Duration::from_millis(100), 0).await,
        Err(QueryError::ReadUnavailableTimeout { .. })
    ));
    relays
        .source
        .tips_unavailable
        .store(false, Ordering::SeqCst);
    let split = hellas_sdk::coin_owner::OwnerReshape::prepare(
        &client,
        devnet.network(),
        CLIENT_OWNER.key().into_kernel(),
        &outputs.as_slice()[1..2],
        hellas_kernel::CoinDelegation::Plain(client_settlement().party_key()),
        Some(100),
    )
    .await
    .unwrap();
    client
        .submit_tx(Transaction::Kernel(
            split
                .clone()
                .authorize(CLIENT_OWNER.authorize(split.payload_hash()))
                .unwrap(),
        ))
        .await
        .unwrap();
    devnet.seal().await;
    let short = hellas_sdk::coin_owner::OwnerReshape::split(
        &client,
        devnet.network(),
        CLIENT_OWNER.key().into_kernel(),
        504,
        client_settlement().party_key(),
    )
    .await;
    assert!(
        matches!(
            short,
            Err(hellas_sdk::coin_owner::CoinOwnerError::Insufficient {
                required: 504,
                available: 503
            })
        ),
        "five otherwise eligible inputs cannot fund a four-input channel reshape: {short:?}"
    );
    relays.shutdown().await;
    devnet.shutdown().await;
}

pub(super) async fn opening_cancellation_releases_the_mounted_client_journal(
    runtime: commonware_runtime::tokio::Context,
) {
    use hellas_channel::work_store::{ChannelStore, WorkStoreError, journal::JournalError};
    let mut case = paid_fixture(runtime).await;
    let mut session = sealing_while(
        &mut case.devnet,
        Duration::from_millis(100),
        PaidWorkSession::open(
            case.options.clone(),
            case.endpoint.clone(),
            client_settlement(),
            case.owner.clone(),
            SessionOpenMode::Any,
            SessionFundingOptions::default(),
        ),
    )
    .await
    .unwrap();
    let descriptor = session.descriptor().clone();
    // Reopening against a replayed tip must anchor nothing new, so every
    // retained journal has to stop at that tip: halt the chain for this part.
    case.devnet.stop_certifying().await;
    let height = case.devnet.height();
    async {
        while session.with_state(|state| state.cursor().0).await.unwrap() < height {
            hellas_channel::test_support::context()
                .sleep(hellas_channel::work::OBSERVATION_SETUP_POLL)
                .await;
        }
    }
    .await;
    let expected = session
        .with_state(|state| state.checkpoint())
        .await
        .unwrap();
    session.shutdown().await;
    drop(session);
    case.relays
        .source
        .archive_replay
        .store(height, Ordering::SeqCst);
    case.relays
        .source
        .applied_replay
        .store(height, Ordering::SeqCst);
    {
        let options = case.options.clone();
        let gate = ObservationGate {
            reads: Arc::new(AtomicUsize::new(0)),
            first_blocked: Arc::new(AtomicUsize::new(0)),
            entered: Arc::new(tokio::sync::Semaphore::new(0)),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        *case.relays.source.observation_gate.lock().unwrap() = Some(gate.clone());
        let mut opening = Box::pin(PaidWorkSession::open(
            options,
            case.endpoint.clone(),
            client_settlement(),
            case.owner.clone(),
            SessionOpenMode::Retained,
            SessionFundingOptions::default(),
        ));
        async {
            tokio::select! {
                result = &mut opening => panic!("opening ended before initial observation: {:?}; applied reads {}, first blocked {}", result.err(), gate.reads.load(Ordering::SeqCst), gate.first_blocked.load(Ordering::SeqCst)),
                permit = gate.entered.acquire() => permit.unwrap().forget(),
            }
        }.await;
        assert_eq!(
            gate.first_blocked.load(Ordering::SeqCst),
            3,
            "the read after the mount is the channel's initial observation"
        );
        assert!(matches!(
            ChannelStore::recover(
                &case.options.journal_root(),
                descriptor.channel().clone(),
                hellas_kernel::Side::A,
                case.options.content.clone(),
                &hellas_kernel::Secp256k1Verifier::new()
            )
            .await,
            Err(WorkStoreError::Journal(JournalError::Locked { .. }))
        ));
        drop(opening);
        let mut recovered = ChannelStore::recover(
            &case.options.journal_root(),
            descriptor.channel().clone(),
            hellas_kernel::Side::A,
            case.options.content.clone(),
            &hellas_kernel::Secp256k1Verifier::new(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(recovered.state().checkpoint(), expected);
        assert_eq!(
            gate.release.available_permits(),
            0,
            "the network gate is still blocked during canonical reopen"
        );
        recovered.close().await.unwrap();
        drop(recovered);
        *case.relays.source.observation_gate.lock().unwrap() = None;
        gate.release.close();
        case.relays.source.archive_replay.store(0, Ordering::SeqCst);
        case.relays.source.applied_replay.store(0, Ordering::SeqCst);
        case.devnet.keep_certifying();
        let mut reopened = PaidWorkSession::open(
            case.options.clone(),
            case.endpoint.clone(),
            client_settlement(),
            case.owner.clone(),
            SessionOpenMode::Retained,
            SessionFundingOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            reopened.descriptor().channel().id(),
            descriptor.channel().id()
        );
        reopened.shutdown().await;
        drop(reopened);
    }
    case.endpoint.close().await;
    case.provider.shutdown().await.unwrap();
    case.provider_content.close().await;
    case.relays.shutdown().await;
    case.devnet.shutdown().await;
}
