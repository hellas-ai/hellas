use super::*;
use crate::{Mempool, light_client::QueryError};
use bytes::Bytes;
use hellas_channel::test_support::context;
use hellas_kernel::Encode as _;
use hellas_kernel::test_support::valid_open_tx;
use hellas_rpc::pb::services::light_client::LightClientClientImpl;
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
    /// When set, the tip and the one block this server can authenticate.
    certified: Option<FinalizedBlock>,
}

impl LightClientApi for MempoolClient {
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
        if let Some(certified) = &self.certified {
            return Ok(Some(certified.snapshot.clone()));
        }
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
        query: FinalizedBlockQuery,
    ) -> Result<Option<FinalizedBlock>, QueryError> {
        let certified = self.certified.clone().expect("a certified block to serve");
        assert_eq!(
            query,
            FinalizedBlockQuery::Payload(certified.snapshot.payload)
        );
        Ok(Some(certified))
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
    let client = MuxTransport::spawn::<64, _>(
        MuxRole::Client,
        MuxConfig::default(),
        Pipe {
            out: to_server,
            inbox: client_inbox,
        },
        TransportContext::default(),
    );
    let server = MuxTransport::spawn::<64, _>(
        MuxRole::Server,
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
    let rpc = LightClientRpc::new(client, activity_tx, context());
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
    let rpc = LightClientRpc::new(client, activity_tx, context());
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
    let state = LightClientRpcState::new(context());
    let blocker = Arc::new(ResponseBlocker::default());
    let client = MempoolClient {
        response_blocker: Some(blocker.clone()),
        ..MempoolClient::default()
    };
    let forced_submit_outcome = client.forced_submit_outcome.clone();
    let (activity_tx, _activity_rx) = broadcast::channel(1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bound_server = spawn_listener(listener, client.clone(), activity_tx.clone(), state.clone());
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
    async {
        while blocker.started.load(Ordering::SeqCst) < 4 {
            blocker.notify.notified().await;
        }
    }
    .await;
    context().sleep(Duration::from_millis(20)).await;

    let overflow = wire_b
        .submit_work_response(response_request.clone())
        .await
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
    let rpc = LightClientRpc::new(client, activity, context());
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

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (activity_tx, _activity_rx) = broadcast::channel(8);
    let server = spawn_listener(
        listener,
        MempoolClient::default(),
        activity_tx,
        LightClientRpcState::new(context()),
    );
    let client = RemoteLightClient::connect(format!("ws://{addr}"), test_proof_verifier())
        .await
        .unwrap();
    let _activity = client.subscribe_activity(Vec::new()).await.unwrap();

    let validators = client.get_validators().await.unwrap();
    assert_eq!(validators, ["validator-a"]);

    server.abort();
}

/// The server may close a connection under a live subscription, as its idle
/// and lifetime deadlines do. The client's next call reconnects instead of
/// failing on the closed carrier.
#[cfg(feature = "client")]
#[tokio::test]
async fn a_call_after_the_server_closes_the_connection_succeeds_on_a_fresh_connection() {
    use crate::{LightClient as _, client::RemoteLightClient};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (activity_tx, _activity_rx) = broadcast::channel(8);
    let service = LightClientRpc::new(MempoolClient::default(), activity_tx, context());
    let (close, closed) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        // Dropping the first connection's server closes its carrier.
        tokio::select! {
            _ = serve_connection(stream, service.clone()) => panic!("the client keeps its connection"),
            _ = closed => {}
        }
        let mut connections = JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            connections.spawn(serve_connection(stream, service.clone()));
        }
    });
    let client = RemoteLightClient::connect(format!("ws://{addr}"), test_proof_verifier())
        .await
        .unwrap();
    assert_eq!(client.get_validators().await.unwrap(), ["validator-a"]);
    let mut blocks = client.finalized_blocks().await.unwrap();

    close.send(()).unwrap();
    client.carrier_closed().await;

    let validators = client
        .get_validators()
        .await
        .expect("the call must reconnect after the server closed the idle connection");
    assert_eq!(validators, ["validator-a"]);
    // The ended subscription resubscribes on the fresh connection.
    blocks.next().await.expect("the follower resubscribes");
    server.abort();
}

/// A server tearing a connection down refuses calls that reach it after its
/// acceptor has ended, while a handler still holds the carrier up. The call
/// never ran, so the client makes it once more on a fresh connection instead
/// of failing it.
#[cfg(feature = "client")]
#[tokio::test]
async fn a_call_refused_by_a_closing_connection_runs_on_a_fresh_one() {
    use crate::test_support::closing::Closing;
    use crate::{LightClient as _, client::RemoteLightClient};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (activity_tx, _activity_rx) = broadcast::channel(8);
    let service = LightClientRpc::new(MempoolClient::default(), activity_tx, context());
    let closing = Closing::default();
    let (stopped, served) = tokio::sync::oneshot::channel();
    let server = tokio::spawn({
        let closing = closing.clone();
        async move {
            let (stream, _) = listener.accept().await.unwrap();
            let ws = accept_async_with_config(stream, Some(hellas_wire::ws::websocket_config()))
                .await
                .unwrap();
            let transport = hellas_wire::ws::accept_upgraded(ws, None).unwrap();
            serve_light_client_transport(closing.wrap(transport), service.clone())
                .await
                .unwrap();
            stopped.send(()).unwrap();
            let mut connections = JoinSet::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                connections.spawn(serve_connection(stream, service.clone()));
            }
        }
    });
    let client = RemoteLightClient::connect(format!("ws://{addr}"), test_proof_verifier())
        .await
        .unwrap();
    assert_eq!(client.get_validators().await.unwrap(), ["validator-a"]);

    closing.close();
    served.await.unwrap();
    let validators = client
        .get_validators()
        .await
        .expect("a call the closing connection refused runs on a fresh one");
    assert_eq!(validators, ["validator-a"]);
    closing.release();
    server.abort();
}

/// `get_latest_block` reads the tip and then the block that authenticates
/// it, as one read. A peer in front of the server answers the tip, then
/// refuses the block's stream as a closing mux would. The whole read runs
/// again on a fresh connection, the tip included, and succeeds.
#[cfg(feature = "client")]
#[tokio::test]
async fn a_refused_second_rpc_runs_the_whole_read_again() {
    use crate::{LightClient as _, client::RemoteLightClient};

    let (verifier, certified) = crate::proof_verify::tests::certified_block();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let (activity_tx, _activity_rx) = broadcast::channel(8);
    let service = LightClientRpc::new(
        MempoolClient {
            certified: Some(certified.clone()),
            ..MempoolClient::default()
        },
        activity_tx,
        context(),
    );
    let server = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            let (stream, _) = upstream.accept().await.unwrap();
            connections.spawn(serve_connection(stream, service.clone()));
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // The (connection, method) of every Open the peer passed on.
    let opens = Arc::new(std::sync::Mutex::new(Vec::new()));
    let peer = tokio::spawn({
        let opens = opens.clone();
        async move {
            let mut relays = JoinSet::new();
            let mut connection = 0;
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                relays.spawn(relay_refusing_second_open(
                    stream,
                    upstream_addr,
                    connection,
                    opens.clone(),
                ));
                connection += 1;
            }
        }
    });

    let client = RemoteLightClient::connect(format!("ws://{addr}"), Arc::new(verifier))
        .await
        .unwrap();
    let latest = client
        .get_latest_block()
        .await
        .expect("the refused read runs again on a fresh connection")
        .expect("the server has a tip");
    assert_eq!(latest, certified.snapshot);
    let opens = opens.lock().unwrap().clone();
    let [(0, tip), (1, tip_again), (1, block)] = opens[..] else {
        panic!("one Open passed on the first connection and two on the second: {opens:?}");
    };
    assert_eq!(tip, tip_again, "the tip is read again, not only the block");
    assert_ne!(tip, block);
    peer.abort();
    server.abort();
}

/// Relay one WebSocket connection to the server at `upstream`. On the
/// first connection, the second Open is not passed on: the peer resets it
/// with `Refused` and drops the rest of that stream, as a server mux that
/// can accept nothing more does.
#[cfg(feature = "client")]
async fn relay_refusing_second_open(
    client: TcpStream,
    upstream: std::net::SocketAddr,
    connection: usize,
    opens: Arc<std::sync::Mutex<Vec<(usize, u32)>>>,
) {
    use futures::{SinkExt as _, StreamExt as _};
    use hellas_wire::mux::{decode_keyed_frame, encode_keyed_frame};
    use hellas_wire::{Frame, ResetFrame};
    use tokio_tungstenite::tungstenite::Message;

    let config = hellas_wire::ws::websocket_config();
    let mut near = accept_async_with_config(client, Some(config))
        .await
        .unwrap();
    let (mut far, _) = tokio_tungstenite::connect_async_with_config(
        format!("ws://{upstream}"),
        Some(config),
        false,
    )
    .await
    .unwrap();
    let mut refused = None;
    let mut passed = 0;
    loop {
        tokio::select! {
            message = near.next() => {
                let Some(Ok(message)) = message else { break };
                if let Message::Binary(bytes) = &message {
                    let keyed = decode_keyed_frame(bytes).unwrap();
                    if refused == Some(keyed.key) {
                        continue;
                    }
                    if let Frame::Open(open) = &keyed.frame {
                        if connection == 0 && passed == 1 {
                            refused = Some(keyed.key);
                            let reset = Frame::Reset(ResetFrame {
                                code: WireCode::Refused,
                            });
                            if near
                                .send(Message::Binary(encode_keyed_frame(keyed.key, &reset)))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                        passed += 1;
                        opens.lock().unwrap().push((connection, open.method_id));
                    }
                }
                if far.send(message).await.is_err() {
                    break;
                }
            }
            message = far.next() => {
                let Some(Ok(message)) = message else { break };
                if near.send(message).await.is_err() {
                    break;
                }
            }
        }
    }
}

#[test]
fn activity_event_contains_validator_observation_timestamp() {
    let event = activity_to_proto(
        ConsensusActivity::Nullify {
            epoch: 1,
            view: 2,
            signer: 3,
            signature: vec![4],
        },
        UnixMillis(1_700_000_000_000),
    );
    assert_eq!(event.relay_timestamps, [1_700_000_000_000]);
}

/// One submission to one validator is one `rpc_ms` sample.
///
/// A client writes to one validator at a time, so the seam emits the
/// per-validator term and the reader takes the maximum over validators.
/// The interval is the whole call, which is where a submitter actually
/// waits; the server's own worker and validation samples happen inside it.
#[cfg(feature = "client")]
#[tokio::test]
async fn one_validator_submission_is_one_rpc_sample() {
    use crate::{LightClient as _, client::RemoteLightClient};
    use hellas_rpc::observe::Samples;
    use tracing::instrument::WithSubscriber as _;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (activity_tx, _activity_rx) = broadcast::channel(1);
    let server = spawn_listener(
        listener,
        MempoolClient::default(),
        activity_tx,
        LightClientRpcState::new(context()),
    );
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
        assert!(
            stream.read_u8().await.is_err(),
            "a full global budget closes the new socket"
        );
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (activity, _) = broadcast::channel(1);
    let server = tokio::spawn(serve_listener(
        listener,
        MempoolClient::default(),
        activity,
        LightClientRpcState::new(context()),
        hellas_wire::admission::ConnectionSlots::new(3, 1, 1),
    ));
    // Loopback peers skip the per-source caps (1 here) but not the global pool.
    let mut admitted = Vec::new();
    for _ in 0..3 {
        admitted.push(TcpStream::connect(addr).await.unwrap());
    }
    refused(TcpStream::connect(addr).await.unwrap()).await;
    // The handshake deadline would close the older admitted sockets first, so
    // their staying open shows the refusal did not wait for it.
    for stream in &admitted {
        assert_eq!(
            stream.try_read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "admitted connections remain usable while excess connections are refused"
        );
    }
    server.abort();
}

#[tokio::test]
async fn subscriptions_are_capped_without_starving_unary_requests() {
    let (client, transport) = transport_pair();
    let (activity, _) = broadcast::channel(16);
    let server = tokio::spawn(serve_light_client_transport(
        transport,
        LightClientRpc::new(MempoolClient::default(), activity.clone(), context()),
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
    async {
        while activity.receiver_count() < 8 {
            tokio::task::yield_now().await;
        }
    }
    .await;
    let mut excess = client
        .subscribe_activity(pb::SubscribeActivityRequest::default())
        .await
        .unwrap();
    assert!(excess.next().await.is_none());
    assert_eq!(
        excess.finish().unwrap_err().code,
        WireCode::ResourceExhausted
    );
    let validators = client
        .get_validators(pb::GetValidatorsRequest {})
        .await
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
            context(),
        ),
    ));
    let client = Arc::new(LightClientClientImpl::new(client));
    let mut calls = JoinSet::new();
    for _ in 0..20 {
        let client = client.clone();
        calls.spawn(async move { client.get_validators(pb::GetValidatorsRequest {}).await });
    }
    async {
        while blocker.started.load(Ordering::SeqCst) < 16 {
            blocker.notify.notified().await;
        }
    }
    .await;
    context().sleep(Duration::from_millis(20)).await;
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
