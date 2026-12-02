use super::*;
use crate::{Mempool, light_client::QueryError};
use bytes::Bytes;
use hellas_channel::test_support::HANG_GUARD;
use hellas_kernel::Encode as _;
use hellas_kernel::test_support::valid_open_tx;
use hellas_rpc::pb::services::light_client::LightClientClientImpl;
use hellas_wire::DefaultClock;
use hellas_wire::mux::{MessagePipe, MuxConfig, MuxTransport, Role as MuxRole};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore, mpsc};

fn test_proof_verifier() -> Arc<crate::proof_verify::ProofVerifier> {
    let profile = crate::genesis::ChainProfile::known(crate::genesis::Chain::Devnet);
    Arc::new(crate::proof_verify::ProofVerifier::for_profile(&profile).unwrap())
}

struct ResponseBlocker {
    started: AtomicUsize,
    notify: Notify,
    release: Semaphore,
}

impl Default for ResponseBlocker {
    fn default() -> Self {
        Self {
            started: AtomicUsize::new(0),
            notify: Notify::new(),
            release: Semaphore::new(0),
        }
    }
}

#[derive(Clone, Default)]
struct MempoolClient {
    mempool: Mempool,
    height: Arc<AtomicU64>,
    response_blocker: Option<Arc<ResponseBlocker>>,
    validators_blocker: Option<Arc<ResponseBlocker>>,
    forced_submit_outcome: Arc<std::sync::Mutex<Option<SubmitTxOutcome>>>,
}

impl LightClientApi for MempoolClient {
    async fn get_state_root(&self) -> Result<Option<Digest>, QueryError> {
        panic!("unused test method")
    }

    async fn get_object_proofs(
        &self,
        _request: hellas_rpc::pb::chain::GetObjectProofsRequest,
    ) -> Result<hellas_rpc::pb::chain::GetObjectProofsResponse, QueryError> {
        panic!("unused test method")
    }

    async fn get_plain_objects(
        &self,
        _request: hellas_rpc::pb::chain::GetObjectProofsRequest,
    ) -> Result<hellas_rpc::pb::chain::GetObjectsResponse, QueryError> {
        panic!("unused test method")
    }

    async fn get_objects(
        &self,
        _keys: Vec<crate::domain::ObjectKey>,
    ) -> Result<Option<crate::Verified<crate::ObjectSnapshot>>, QueryError> {
        panic!("unused test method")
    }

    async fn get_holdings(
        &self,
        _owner: crate::domain::SettlementKey,
        _after: Option<crate::domain::ObjectKey>,
    ) -> Result<Option<crate::Verified<crate::ObjectSnapshot>>, QueryError> {
        panic!("unused test method")
    }

    async fn get_finalization(&self, _payload: Digest) -> Result<Option<Vec<u8>>, QueryError> {
        panic!("unused test method")
    }

    async fn get_latest_block(&self) -> Result<Option<LatestBlock>, QueryError> {
        let height = self.height.load(Ordering::SeqCst);
        Ok((height != 0).then(|| LatestBlock {
            height,
            payload: Digest::from([0; 32]),
            state_root: Digest::from([0; 32]),
            finalization: vec![],
        }))
    }

    async fn get_finalized_block(
        &self,
        _query: FinalizedBlockQuery,
    ) -> Result<Option<FinalizedBlock>, QueryError> {
        panic!("unused test method")
    }

    async fn submit_tx(&self, tx: Transaction) -> Result<SubmitTxOutcome, QueryError> {
        if let Some(outcome) = *self.forced_submit_outcome.lock().unwrap() {
            return Ok(outcome);
        }
        if tx.response().is_some()
            && let Some(blocker) = &self.response_blocker
        {
            blocker.started.fetch_add(1, Ordering::SeqCst);
            blocker.notify.notify_one();
            blocker.release.acquire().await.unwrap().forget();
        }
        Ok(self.mempool.test_submit(tx).await)
    }

    async fn get_validators(&self) -> Result<Vec<String>, QueryError> {
        if let Some(blocker) = &self.validators_blocker {
            blocker.started.fetch_add(1, Ordering::SeqCst);
            blocker.notify.notify_one();
            blocker.release.acquire().await.unwrap().forget();
        }
        Ok(vec!["validator-a".to_string()])
    }

    async fn get_consensus_info(&self) -> Result<ConsensusInfo, QueryError> {
        panic!("unused test method")
    }
}

fn kernel_request(bytes: Vec<u8>) -> pb::SubmitTxRequest {
    pb::SubmitTxRequest {
        tx: Some(submit_tx_request::Tx::KernelTx(bytes)),
    }
}

struct Pipe {
    out: mpsc::UnboundedSender<Bytes>,
    inbox: mpsc::UnboundedReceiver<Bytes>,
}

impl MessagePipe for Pipe {
    type SendError = std::io::Error;
    type RecvError = std::io::Error;

    async fn send_message(&mut self, bytes: Bytes) -> Result<(), Self::SendError> {
        self.out
            .send(bytes)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))
    }

    async fn recv_message(&mut self) -> Result<Option<Bytes>, Self::RecvError> {
        Ok(self.inbox.recv().await)
    }
}

fn transport_pair() -> (MuxTransport, MuxTransport) {
    transport_pair_with_context(TransportContext::default())
}

fn transport_pair_with_context(context: TransportContext) -> (MuxTransport, MuxTransport) {
    let (to_server, server_inbox) = mpsc::unbounded_channel();
    let (to_client, client_inbox) = mpsc::unbounded_channel();
    let client = MuxTransport::spawn::<64, _, _>(
        MuxRole::Client,
        DefaultClock,
        MuxConfig::default(),
        Pipe {
            out: to_server,
            inbox: client_inbox,
        },
        TransportContext::default(),
    );
    let server = MuxTransport::spawn::<64, _, _>(
        MuxRole::Server,
        DefaultClock,
        MuxConfig::default(),
        Pipe {
            out: to_client,
            inbox: server_inbox,
        },
        context,
    );
    (client, server)
}

fn synthetic_response_request() -> SubmitWorkResponseRequest {
    let fixture = crate::domain::test_channel::TestChannel::new(0);
    let response = fixture.response(hellas_kernel::StartId::default(), hellas_kernel::Side::B, 9);
    let mut bytes = vec![0; response.encoded_size()];
    let written = response.write_to(&mut bytes);
    bytes.truncate(written);
    SubmitWorkResponseRequest { response: bytes }
}

#[tokio::test]
async fn kernel_submit_boundary_accepts_only_exact_bounded_canonical_bytes() {
    let client = MempoolClient::default();
    let mempool = client.mempool.clone();
    let (activity_tx, _activity_rx) = broadcast::channel(1);
    let rpc = LightClientRpc::new(client, activity_tx);
    let tx = valid_open_tx().expect("valid kernel open fixture");
    let mut canonical = vec![0; KernelTx::MAX_ENCODED_SIZE];
    let encoded_len = tx.write_to(&mut canonical);
    canonical.truncate(encoded_len);

    let response = LightClientHandler::submit_tx(
        &rpc,
        kernel_request(canonical.clone()),
        TransportContext::default(),
    )
    .await
    .expect("canonical kernel transaction is accepted");
    assert_eq!(response.outcome, ProtoSubmitTxOutcome::Enqueued as i32);
    let pending = mempool.test_transactions().await;
    assert_eq!(pending.len(), 1);
    let Transaction::Kernel(pending_tx) = &pending[0];
    assert_eq!(pending_tx, &tx);

    let mut trailing = canonical;
    trailing.push(0);
    for invalid in [
        vec![0xff],
        trailing,
        vec![0; KernelTx::MAX_ENCODED_SIZE + 1],
    ] {
        let error = LightClientHandler::submit_tx(
            &rpc,
            kernel_request(invalid),
            TransportContext::default(),
        )
        .await
        .expect_err("invalid kernel transaction is rejected");
        assert_eq!(error.code(), WireCode::InvalidArgument);
    }
    assert_eq!(mempool.test_transactions().await.len(), 1);
}

#[tokio::test]
async fn round2_full_is_observable() {
    use crate::execution::test_support::kernel_fixture_at;

    let client = MempoolClient::default();
    let mut first = None;
    for index in 0..crate::GENERAL_MEMPOOL_CAPACITY {
        let fixture =
            kernel_fixture_at(10, (index * 2) as u16, 7, 8).expect("distinct valid kernel fixture");
        let tx = Transaction::Kernel(fixture.open);
        first.get_or_insert_with(|| tx.clone());
        assert_eq!(
            client.mempool.test_submit(tx).await,
            SubmitTxOutcome::Enqueued
        );
    }
    assert_eq!(
        client
            .mempool
            .test_submit(first.expect("the capacity is non-zero"))
            .await,
        SubmitTxOutcome::Duplicate,
        "a resident digest stays duplicate even when the mempool is full",
    );

    let (activity_tx, _activity_rx) = broadcast::channel(1);
    let rpc = LightClientRpc::new(client, activity_tx);
    let fixture = kernel_fixture_at(10, 400, 7, 8).expect("overflow fixture");
    let mut canonical = vec![0; KernelTx::MAX_ENCODED_SIZE];
    let encoded_len = fixture.open.write_to(&mut canonical);
    canonical.truncate(encoded_len);

    let response =
        LightClientHandler::submit_tx(&rpc, kernel_request(canonical), TransportContext::default())
            .await
            .expect("a full mempool is an observable submission outcome");
    assert_eq!(response.outcome, ProtoSubmitTxOutcome::Full as i32);
}

#[tokio::test]
async fn bound_and_relay_transports_answer_from_one_node_state() {
    let state = LightClientRpcState::default();
    let blocker = Arc::new(ResponseBlocker::default());
    let client = MempoolClient {
        response_blocker: Some(blocker.clone()),
        ..MempoolClient::default()
    };
    let forced_submit_outcome = client.forced_submit_outcome.clone();
    let (activity_tx, _activity_rx) = broadcast::channel(1);
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let bound_server =
        spawn_light_client_server(addr, client.clone(), activity_tx.clone(), state.clone())
            .await
            .unwrap();
    let bound_transport = hellas_wire::ws::connect(&format!("ws://{addr}"))
        .await
        .unwrap();

    // This pair has the direction of an outbound relay connection: the
    // relay owns the client-role half and opens calls toward the node's
    // server-role half.
    let (relay_transport, node_transport) = transport_pair();
    let relay_server = tokio::spawn(serve_light_client_transport(
        node_transport,
        LightClientRpc::with_state(client.clone(), activity_tx.clone(), state.clone()),
    ));
    let wire_a = LightClientClientImpl::new(bound_transport);
    let wire_b = LightClientClientImpl::new(relay_transport);

    for wire in [&wire_a, &wire_b] {
        let validators = wire
            .get_validators(pb::GetValidatorsRequest {})
            .await
            .expect("both transports answer a real light-client request");
        assert_eq!(validators.validators, ["validator-a"]);
    }

    let response_request = synthetic_response_request();
    let mut held = Vec::new();
    for _ in 0..16 {
        let wire = wire_a.clone();
        let request = response_request.clone();
        held.push(tokio::spawn(async move {
            wire.submit_work_response(request).await
        }));
    }
    tokio::time::timeout(HANG_GUARD, async {
        while blocker.started.load(Ordering::SeqCst) < 4 {
            blocker.notify.notified().await;
        }
    })
    .await
    .expect("four response workers start");
    tokio::time::sleep(Duration::from_millis(20)).await;

    let overflow = tokio::time::timeout(
        HANG_GUARD,
        wire_b.submit_work_response(response_request.clone()),
    )
    .await
    .expect("the second transport receives a prompt saturation result")
    .expect_err("all sixteen node response permits are held by the first transport");
    assert_eq!(overflow.code(), WireCode::ResourceExhausted, "{overflow:?}");

    blocker.release.add_permits(16);
    for call in held {
        call.await
            .expect("response task")
            .expect("held response eventually completes");
    }

    let tx = valid_open_tx().expect("general transaction fixture");
    let mut canonical = vec![0; KernelTx::MAX_ENCODED_SIZE];
    let written = tx.write_to(&mut canonical);
    canonical.truncate(written);
    let request = kernel_request(canonical);
    for wire in [
        &wire_a, &wire_a, &wire_a, &wire_a, &wire_b, &wire_b, &wire_b, &wire_b,
    ] {
        let response = wire
            .submit_tx(request.clone())
            .await
            .expect("the first eight anonymous attempts reach the handler");
        assert!(matches!(
            ProtoSubmitTxOutcome::try_from(response.outcome),
            Ok(ProtoSubmitTxOutcome::Enqueued | ProtoSubmitTxOutcome::Duplicate)
        ));
    }
    let ninth = wire_b
        .submit_tx(request)
        .await
        .expect("the shared anonymous budget returns an outcome");
    assert_eq!(ninth.outcome, ProtoSubmitTxOutcome::Full as i32);

    let exhausted = wire_b
        .submit_work_response(response_request.clone())
        .await
        .unwrap();
    assert_eq!(exhausted.outcome, ProtoSubmitTxOutcome::Full as i32);
    // A distinct vouched source still reaches validation. This traverses the
    // generated response dispatcher, so dropping its context would fail here.
    let (peer_transport, node_transport) = transport_pair_with_context(TransportContext {
        peer: Some(PeerIdentity([42; 32])),
        auth_level: hellas_wire::AuthLevel::Vouched,
        ..TransportContext::default()
    });
    let peer_server = tokio::spawn(serve_light_client_transport(
        node_transport,
        LightClientRpc::with_state(client, activity_tx, state),
    ));
    let wire_peer = LightClientClientImpl::new(peer_transport);
    *forced_submit_outcome.lock().unwrap() = Some(SubmitTxOutcome::ValidationRejected);
    let rejected = wire_peer
        .submit_work_response(response_request)
        .await
        .expect("validation rejection survives the response wire route");
    assert_eq!(rejected.outcome, 4);
    assert_eq!(
        ProtoSubmitTxOutcome::try_from(rejected.outcome),
        Ok(ProtoSubmitTxOutcome::ValidationRejected),
    );

    bound_server.abort();
    relay_server.abort();
    peer_server.abort();
}

#[tokio::test]
async fn response_attempts_share_verified_sources_and_reset_only_at_a_new_height() {
    let client = MempoolClient::default();
    *client.forced_submit_outcome.lock().unwrap() = Some(SubmitTxOutcome::ValidationRejected);
    let height = client.height.clone();
    let (activity, _) = broadcast::channel(1);
    let rpc = LightClientRpc::new(client, activity);
    let other_connection = rpc.clone();
    let request = synthetic_response_request();
    let peer = |id: u16, authenticated: bool| {
        let mut key = [0; 32];
        key[..2].copy_from_slice(&id.to_be_bytes());
        TransportContext {
            peer: Some(PeerIdentity(key)),
            auth_level: if authenticated {
                hellas_wire::AuthLevel::Vouched
            } else {
                hellas_wire::AuthLevel::None
            },
            ..TransportContext::default()
        }
    };
    // Claimed IDs cannot manufacture distinct sources, and rejected validation
    // still consumes an attempt. Clones/connections share the same source state.
    for index in 0..9 {
        let response = LightClientHandler::submit_work_response(
            if index % 2 == 0 {
                &rpc
            } else {
                &other_connection
            },
            request.clone(),
            peer(index, false),
        )
        .await
        .unwrap();
        let expected = if index < 8 {
            ProtoSubmitTxOutcome::ValidationRejected
        } else {
            ProtoSubmitTxOutcome::Full
        };
        assert_eq!(response.outcome, expected as i32);
    }
    // Anonymous exhaustion does not charge a vouched identity. The full bounded
    // source table refuses newcomers without evicting a source's prior usage.
    for id in 0..255 {
        let response =
            LightClientHandler::submit_work_response(&rpc, request.clone(), peer(id, true))
                .await
                .unwrap();
        assert_eq!(
            response.outcome,
            ProtoSubmitTxOutcome::ValidationRejected as i32
        );
    }
    let refused = LightClientHandler::submit_work_response(&rpc, request.clone(), peer(255, true))
        .await
        .unwrap();
    assert_eq!(refused.outcome, ProtoSubmitTxOutcome::Full as i32);
    for index in 1..9 {
        let response = LightClientHandler::submit_work_response(
            &other_connection,
            request.clone(),
            peer(0, true),
        )
        .await
        .unwrap();
        let expected = if index < 8 {
            ProtoSubmitTxOutcome::ValidationRejected
        } else {
            ProtoSubmitTxOutcome::Full
        };
        assert_eq!(response.outcome, expected as i32);
    }
    height.store(1, Ordering::SeqCst);
    for _ in 0..8 {
        let response =
            LightClientHandler::submit_work_response(&rpc, request.clone(), peer(255, true))
                .await
                .unwrap();
        assert_eq!(
            response.outcome,
            ProtoSubmitTxOutcome::ValidationRejected as i32
        );
    }
    height.store(0, Ordering::SeqCst);
    let refused = LightClientHandler::submit_work_response(
        &other_connection,
        request.clone(),
        peer(255, true),
    )
    .await
    .unwrap();
    assert_eq!(refused.outcome, ProtoSubmitTxOutcome::Full as i32);
    height.store(2, Ordering::SeqCst);
    let response = LightClientHandler::submit_work_response(&rpc, request, peer(255, true))
        .await
        .unwrap();
    assert_eq!(
        response.outcome,
        ProtoSubmitTxOutcome::ValidationRejected as i32
    );
}

#[cfg(feature = "client")]
#[tokio::test]
async fn activity_stream_does_not_block_unary_requests() {
    use crate::{LightClient as _, client::RemoteLightClient};

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let (activity_tx, _activity_rx) = broadcast::channel(8);
    let server = spawn_light_client_server(
        addr,
        MempoolClient::default(),
        activity_tx,
        LightClientRpcState::default(),
    )
    .await
    .unwrap();
    let client = RemoteLightClient::connect(format!("ws://{addr}"), test_proof_verifier())
        .await
        .unwrap();
    let _activity = client.subscribe_activity(Vec::new()).await.unwrap();

    let validators = tokio::time::timeout(HANG_GUARD, client.get_validators())
        .await
        .expect("unary request was blocked behind activity stream")
        .unwrap();
    assert_eq!(validators, ["validator-a"]);

    server.abort();
}

/// The server closes a connection that opens no call for `IDLE_TIMEOUT`,
/// quiet subscriptions included. The client's next call reconnects instead
/// of failing on the closed carrier.
#[cfg(feature = "client")]
#[tokio::test]
async fn a_call_after_the_server_idle_close_succeeds_on_a_fresh_connection() {
    use crate::{LightClient as _, client::RemoteLightClient};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let (activity_tx, _activity_rx) = broadcast::channel(8);
    let server = spawn_light_client_server(
        addr,
        MempoolClient::default(),
        activity_tx,
        LightClientRpcState::default(),
    )
    .await
    .unwrap();
    let client = RemoteLightClient::connect(format!("ws://{addr}"), test_proof_verifier())
        .await
        .unwrap();
    assert_eq!(client.get_validators().await.unwrap(), ["validator-a"]);
    // A quiet subscription does not keep the connection open.
    let mut blocks = client.finalized_blocks().await.unwrap();

    // Only the idle deadline is virtual; the sockets stay real.
    tokio::time::pause();
    tokio::time::advance(IDLE_TIMEOUT).await;
    client.carrier_closed().await;
    tokio::time::resume();

    let validators = tokio::time::timeout(HANG_GUARD, client.get_validators())
        .await
        .expect("the call must not hang on the closed connection")
        .expect("the call must reconnect after the server closed the idle connection");
    assert_eq!(validators, ["validator-a"]);
    // The ended subscription resubscribes on the fresh connection.
    tokio::time::timeout(HANG_GUARD, blocks.next())
        .await
        .expect("an ended subscription wakes its follower")
        .expect("the follower resubscribes");
    server.abort();
}

#[test]
fn activity_event_contains_validator_observation_timestamp() {
    let before = unix_time_ms();
    let event = activity_to_proto(ConsensusActivity::Nullify {
        epoch: 1,
        view: 2,
        signer: 3,
        signature: vec![4],
    });
    let after = unix_time_ms();

    assert_eq!(event.relay_timestamps.len(), 1);
    assert!((before..=after).contains(&event.relay_timestamps[0]));
}

/// One submission to one validator is one `rpc_ms` sample.
///
/// §4 maximises `rpc_ms + response_worker_ms + validation_ms` over
/// six validators, and this tree fans a write to one validator at a
/// time (`crates/cli/src/commands/serve/node.rs`), so what a seam can
/// honestly emit is the per-validator term and the maximum is the
/// reader's. The interval is the whole call, which is where a
/// submitter actually waits — the server's own worker and validation
/// samples happen inside it.
#[cfg(feature = "client")]
#[tokio::test]
async fn one_validator_submission_is_one_rpc_sample() {
    use crate::{LightClient as _, client::RemoteLightClient};
    use hellas_rpc::observe::Samples;
    use tracing::instrument::WithSubscriber as _;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let (activity_tx, _activity_rx) = broadcast::channel(1);
    let server = spawn_light_client_server(
        addr,
        MempoolClient::default(),
        activity_tx,
        LightClientRpcState::default(),
    )
    .await
    .unwrap();
    let client = RemoteLightClient::connect(format!("ws://{addr}"), test_proof_verifier())
        .await
        .unwrap();
    let samples = std::sync::Arc::new(Samples::new());

    let tx = Transaction::Kernel(valid_open_tx().expect("general transaction fixture"));
    let outcome = client
        .submit_tx(tx)
        .with_subscriber(samples.clone())
        .await
        .expect("the validator answers");
    assert!(matches!(
        outcome,
        SubmitTxOutcome::Enqueued | SubmitTxOutcome::Duplicate
    ));

    let calls = samples.of("rpc_ms");
    assert_eq!(calls.len(), 1, "one submission, one sample");
    assert_eq!(
        calls[0].field("method"),
        Some("SubmitTx"),
        "which of the two submission methods this validator was asked",
    );
    assert_eq!(calls[0].field("answered"), Some("true"));
    assert!(calls[0].ms >= 0.0);

    server.abort();
}

#[tokio::test]
async fn tcp_admission_caps_the_global_pool_before_upgrade() {
    use tokio::io::AsyncReadExt as _;
    async fn refused(mut stream: TcpStream) {
        // Refusal must beat the handshake deadline, which would also close
        // the socket; half of it leaves any loaded machine ample slack.
        let read = tokio::time::timeout(HANDSHAKE_TIMEOUT / 2, stream.read_u8())
            .await
            .expect("a full global budget must immediately close the new socket");
        assert!(read.is_err());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (activity, _) = broadcast::channel(1);
    let server = tokio::spawn(serve_listener(
        listener,
        MempoolClient::default(),
        activity,
        LightClientRpcState::default(),
        hellas_wire::admission::ConnectionSlots::new(3, 1, 1),
    ));
    // Loopback peers skip the per-source caps (1 here) but not the global pool.
    let mut admitted = Vec::new();
    for _ in 0..3 {
        admitted.push(TcpStream::connect(addr).await.unwrap());
    }
    refused(TcpStream::connect(addr).await.unwrap()).await;
    for stream in &admitted {
        assert_eq!(
            stream.try_read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "admitted connections remain usable while excess connections are refused"
        );
    }
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn tcp_connections_without_a_websocket_upgrade_hit_the_handshake_deadline() {
    use tokio::io::AsyncReadExt as _;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let mut client = client.unwrap();
    let (stream, _) = accepted.unwrap();
    let (activity, _) = broadcast::channel(1);
    let mut server = Box::pin(serve_connection(
        stream,
        LightClientRpc::new(MempoolClient::default(), activity),
    ));
    // Arm the server's timer before advancing its clock; TCP setup is complete.
    let started = Instant::now();
    assert!(futures_util::poll!(&mut server).is_pending());
    tokio::time::advance(HANDSHAKE_TIMEOUT / 2).await;
    assert!(futures_util::poll!(&mut server).is_pending());
    assert_eq!(
        client.try_read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
    );
    let error = server
        .await
        .expect_err("an incomplete HTTP upgrade must hit the server's deadline");
    assert!(error.is::<tokio::time::error::Elapsed>());
    assert!(started.elapsed() >= HANDSHAKE_TIMEOUT);
    // Observe the real socket only after the server has finished closing it.
    assert!(client.read_u8().await.is_err());
}

#[tokio::test]
async fn subscriptions_are_capped_without_starving_unary_requests() {
    let (client, transport) = transport_pair();
    let (activity, _) = broadcast::channel(16);
    let server = tokio::spawn(serve_light_client_transport(
        transport,
        LightClientRpc::new(MempoolClient::default(), activity.clone()),
    ));
    let client = LightClientClientImpl::new(client);
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(
            client
                .subscribe_activity(pb::SubscribeActivityRequest::default())
                .await
                .unwrap(),
        );
    }
    tokio::time::timeout(HANG_GUARD, async {
        while activity.receiver_count() < 8 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut excess = client
        .subscribe_activity(pb::SubscribeActivityRequest::default())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(HANG_GUARD, excess.next())
            .await
            .expect("the ninth subscription must be refused")
            .is_none()
    );
    assert_eq!(
        excess.finish().unwrap_err().code,
        WireCode::ResourceExhausted
    );
    let validators = tokio::time::timeout(
        HANG_GUARD,
        client.get_validators(pb::GetValidatorsRequest {}),
    )
    .await
    .expect("subscriptions leave unary dispatch capacity")
    .unwrap();
    assert_eq!(validators.validators, ["validator-a"]);
    assert_eq!(activity.receiver_count(), 8);
    server.abort();
}

#[tokio::test]
async fn unary_dispatches_are_bounded_per_connection() {
    let (client, transport) = transport_pair();
    let (activity, _) = broadcast::channel(1);
    let blocker = Arc::new(ResponseBlocker::default());
    let server = tokio::spawn(serve_light_client_transport(
        transport,
        LightClientRpc::new(
            MempoolClient {
                validators_blocker: Some(blocker.clone()),
                ..Default::default()
            },
            activity,
        ),
    ));
    let client = Arc::new(LightClientClientImpl::new(client));
    let mut calls = JoinSet::new();
    for _ in 0..20 {
        let client = client.clone();
        calls.spawn(async move { client.get_validators(pb::GetValidatorsRequest {}).await });
    }
    tokio::time::timeout(HANG_GUARD, async {
        while blocker.started.load(Ordering::SeqCst) < 16 {
            blocker.notify.notified().await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        blocker.started.load(Ordering::SeqCst),
        16,
        "pending RPCs cannot spawn unlimited handlers"
    );
    blocker.release.add_permits(20);
    while let Some(result) = calls.join_next().await {
        result.unwrap().unwrap();
    }
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn idle_light_client_transports_are_reaped() {
    let (_client, transport) = transport_pair();
    let (activity, _) = broadcast::channel(1);
    let server = tokio::spawn(serve_light_client_transport(
        transport,
        LightClientRpc::new(MempoolClient::default(), activity),
    ));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(119)).await;
    assert!(!server.is_finished());
    tokio::time::advance(Duration::from_secs(2)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(
        server.is_finished(),
        "idle streams must release their connection budget"
    );
    server.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn cheap_light_client_requests_cannot_renew_the_connection_forever() {
    let (client, transport) = transport_pair();
    let (activity, _) = broadcast::channel(1);
    let server = tokio::spawn(serve_light_client_transport(
        transport,
        LightClientRpc::new(MempoolClient::default(), activity),
    ));
    let client = LightClientClientImpl::new(client);
    let start = Instant::now();
    loop {
        if client
            .get_validators(pb::GetValidatorsRequest {})
            .await
            .is_err()
        {
            break;
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(
            start.elapsed() <= Duration::from_secs(16 * 60),
            "trickling RPCs cannot renew a slot forever"
        );
    }
    server.await.unwrap().unwrap();
    assert!(start.elapsed() >= Duration::from_secs(15 * 60));
}
