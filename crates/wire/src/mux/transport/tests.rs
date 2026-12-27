use super::*;
use crate::frame::{CreditFrame, EndFrame, Frame, OpenFrame};
use crate::metadata::Trailer;
use crate::mux::{SendBodyOutcome, StreamKey, decode_keyed_frame, encode_keyed_frame};

struct IdlePipe {
    recv_rx: mpsc::UnboundedReceiver<Bytes>,
    dropped: Option<oneshot::Sender<()>>,
}

impl MessagePipe for IdlePipe {
    type SendError = std::io::Error;
    type RecvError = std::io::Error;

    async fn send_message(&mut self, _bytes: Bytes) -> Result<(), Self::SendError> {
        Ok(())
    }

    async fn recv_message(&mut self) -> Result<Option<Bytes>, Self::RecvError> {
        Ok(self.recv_rx.recv().await)
    }
}

impl Drop for IdlePipe {
    fn drop(&mut self) {
        if let Some(dropped) = self.dropped.take() {
            let _ = dropped.send(());
        }
    }
}

/// A pipe that keeps every frame the driver ships, so a test can ask
/// what actually went out rather than what the driver meant to send.
struct RecordingPipe {
    recv_rx: mpsc::UnboundedReceiver<Bytes>,
    sent: mpsc::UnboundedSender<Bytes>,
}

impl MessagePipe for RecordingPipe {
    type SendError = std::io::Error;
    type RecvError = std::io::Error;

    async fn send_message(&mut self, bytes: Bytes) -> Result<(), Self::SendError> {
        let _ = self.sent.send(bytes);
        Ok(())
    }

    async fn recv_message(&mut self) -> Result<Option<Bytes>, Self::RecvError> {
        Ok(self.recv_rx.recv().await)
    }
}

fn open_frame(slot: SlotIndex, generation: u16, method_id: u32) -> Bytes {
    encode_keyed_frame(
        StreamKey::new(slot, generation),
        &Frame::Open(OpenFrame {
            method_id,
            headers: Metadata::new(),
        }),
    )
}

fn body_frame(slot: SlotIndex, generation: u16, payload: &'static [u8]) -> Bytes {
    encode_keyed_frame(
        StreamKey::new(slot, generation),
        &Frame::Body(Bytes::from_static(payload)),
    )
}

fn end_frame(slot: SlotIndex, generation: u16) -> Bytes {
    encode_keyed_frame(
        StreamKey::new(slot, generation),
        &Frame::End(EndFrame {
            status: WireCode::Ok,
            trailer: Trailer::ok(),
        }),
    )
}

/// A slot index is a seat, not a name. A half that lets go of a
/// finished stream cancels that stream and no other — even when the
/// peer has already seated a new stream in the same index.
///
/// The sequence is the one a unary server dispatch produces: it reads
/// one body and never drains to EOF, so its recv half is still "live"
/// when it drops and asks the driver to reset. The peer, meanwhile, is
/// free to reuse the index the moment both terminals have crossed.
#[tokio::test]
async fn a_finished_stream_s_reset_cannot_cancel_the_slot_s_next_tenant() {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (inbound_tx, mut inbound_rx) = mpsc::channel(4);
    let (_wire_tx, wire_rx) = mpsc::unbounded_channel();
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel();
    let mut driver = MuxDriver::<8, _> {
        mux: Multiplexer::new(Role::Server, MuxConfig { stream_window: 6 }),
        pipe: RecordingPipe {
            recv_rx: wire_rx,
            sent: sent_tx,
        },
        cmd_rx,
        cmd_tx: cmd_tx.downgrade(),
        inbound_tx,
        slot_to_chans: Default::default(),
        pending_sends: Default::default(),
        authorities: Default::default(),
        context: TransportContext::default(),
        refused: Default::default(),
    };

    // The peer opens slot 0 generation 1 and completes its request.
    driver.handle_inbound(open_frame(0, 1, 7)).await;
    let first = inbound_rx
        .try_recv()
        .expect("first inbound stream")
        .accept(&cmd_tx);
    let (_send, recv) = crate::transport::Stream::split(first.stream);
    driver.handle_inbound(body_frame(0, 1, b"one")).await;
    driver.handle_inbound(end_frame(0, 1)).await;

    // We answer and close. Both terminals have now crossed on
    // generation 1, which is precisely what entitles the peer to
    // reuse the index.
    let (reply, _replied) = oneshot::channel();
    driver
        .handle_command(Command::CloseSend {
            authority: None,
            key: StreamKey::new(0, 1),
            trailer: None,
            reply,
        })
        .await;
    assert!(driver.flush_outbound().await);

    // The handler drops a recv half it never drained, which asks the
    // driver to reset the stream it was reading.
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    {
        let mut r1 = std::pin::pin!(recv);
        assert!(matches!(
            futures_core::Stream::poll_next(r1.as_mut(), &mut cx),
            std::task::Poll::Ready(Some(Ok(b))) if &b[..] == b"one"
        ));
    }

    // Before that command is served, the peer seats a new stream in
    // the freed index.
    driver.handle_inbound(open_frame(0, 2, 9)).await;
    let second = inbound_rx
        .try_recv()
        .expect("second inbound stream")
        .accept(&cmd_tx);
    let (_send, recv) = crate::transport::Stream::split(second.stream);
    driver.handle_inbound(body_frame(0, 2, b"two")).await;
    while sent_rx.try_recv().is_ok() {}
    let stale_credit = driver.cmd_rx.try_recv().unwrap();
    driver.handle_command(stale_credit).await;

    let stale = driver
        .cmd_rx
        .try_recv()
        .expect("dropping an undrained recv half resets its slot");
    assert!(matches!(
        stale,
        Command::Reset {
            key: StreamKey {
                stream_id: 0,
                generation: 1,
            },
            code: WireCode::Cancelled,
        }
    ));
    driver.handle_command(stale).await;
    assert!(driver.flush_outbound().await);

    // Nothing may have gone out cancelling or crediting the new tenant.
    assert!(sent_rx.try_recv().is_err());

    // And the new tenant's request body must still reach it.
    let mut recv = std::pin::pin!(recv);
    match futures_core::Stream::poll_next(recv.as_mut(), &mut cx) {
        std::task::Poll::Ready(Some(Ok(bytes))) => assert_eq!(&bytes[..], b"two"),
        other => panic!("the new tenant lost its request body: {other:?}"),
    }
    let fresh = driver.cmd_rx.try_recv().unwrap();
    driver.handle_command(fresh).await;
    assert!(driver.flush_outbound().await);
    let c = decode_keyed_frame(&sent_rx.try_recv().unwrap()).unwrap();
    assert_eq!(c.key, StreamKey::new(0, 2));
    assert!(matches!(c.frame, Frame::Credit(f) if f.additional_bytes == 3));
}

#[tokio::test]
async fn blocked_send_resumes_when_peer_credit_arrives() {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (inbound_tx, _inbound_rx) = mpsc::channel(4);
    let (_wire_tx, wire_rx) = mpsc::unbounded_channel();
    let mut driver = MuxDriver::<8, _> {
        mux: Multiplexer::new(Role::Client, MuxConfig { stream_window: 8 }),
        pipe: IdlePipe {
            recv_rx: wire_rx,
            dropped: None,
        },
        cmd_rx,
        cmd_tx: cmd_tx.downgrade(),
        inbound_tx,
        slot_to_chans: Default::default(),
        pending_sends: Default::default(),
        authorities: Default::default(),
        context: TransportContext::default(),
        refused: Default::default(),
    };

    let slot = driver.mux.open(7, Metadata::new()).unwrap();
    driver.mux.next_outbound().expect("open frame");
    assert!(matches!(
        driver
            .mux
            .try_send_body(slot, Bytes::from_static(b"123456")),
        Ok(SendBodyOutcome::Accepted)
    ));
    driver.mux.next_outbound().expect("first body");

    let (reply_tx, mut reply_rx) = oneshot::channel();
    driver.start_send(slot, Bytes::from_static(b"abcdef"), reply_tx);
    assert!(matches!(
        reply_rx.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    let credit = encode_keyed_frame(
        StreamKey::new(slot, 1),
        &Frame::Credit(CreditFrame {
            additional_bytes: 6,
        }),
    );
    driver.handle_inbound(credit).await;
    assert!(reply_rx.await.unwrap().is_ok());
}

#[tokio::test]
async fn dropping_last_transport_owner_drops_the_pipe() {
    let (_wire_tx, wire_rx) = mpsc::unbounded_channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let transport = MuxTransport::spawn::<8, _>(
        Role::Client,
        MuxConfig::default(),
        IdlePipe {
            recv_rx: wire_rx,
            dropped: Some(dropped_tx),
        },
        TransportContext::default(),
    );

    drop(transport);
    dropped_rx
        .await
        .expect("driver must terminate when its final owner disappears");
}

#[tokio::test]
async fn recycled_peer_slots_cannot_overflow_the_inbound_queue() {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (inbound_tx, mut inbound_rx) = mpsc::channel(4);
    let (_wire_tx, wire_rx) = mpsc::unbounded_channel();
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel();
    let mut driver = MuxDriver::<8, _> {
        mux: Multiplexer::new(Role::Server, MuxConfig::default()),
        pipe: RecordingPipe {
            recv_rx: wire_rx,
            sent: sent_tx,
        },
        cmd_rx,
        cmd_tx: cmd_tx.downgrade(),
        inbound_tx,
        slot_to_chans: Default::default(),
        pending_sends: Default::default(),
        authorities: Default::default(),
        context: TransportContext::default(),
        refused: Default::default(),
    };
    for generation in 1..=12 {
        driver.handle_inbound(open_frame(0, generation, 7)).await;
        assert!(driver.flush_outbound().await);
        driver
            .handle_inbound(encode_keyed_frame(
                StreamKey::new(0, generation),
                &Frame::Reset(crate::ResetFrame {
                    code: WireCode::Cancelled,
                }),
            ))
            .await;
        assert!(driver.flush_outbound().await);
    }
    assert_eq!(
        inbound_rx.len(),
        4,
        "resetting slots cannot grow the pending queue"
    );
    let mut refused = 0;
    while let Ok(bytes) = sent_rx.try_recv() {
        if let Frame::Reset(reset) = decode_keyed_frame(&bytes).unwrap().frame {
            assert_eq!(reset.code, WireCode::ResourceExhausted);
            refused += 1;
        }
    }
    assert_eq!(
        refused, 8,
        "every overflowing Open gets a resource-exhausted reset"
    );
    for _ in 0..4 {
        drop(inbound_rx.try_recv().unwrap().accept(&cmd_tx));
    }
    driver.handle_inbound(open_frame(0, 13, 99)).await;
    assert_eq!(
        inbound_rx.try_recv().unwrap().accept(&cmd_tx).method_id,
        99,
        "draining restores admission"
    );
}

fn connected_pair() -> (MuxTransport, MuxTransport) {
    let (client, server) = tokio::io::duplex(1 << 20);
    let spawn = |role, io| {
        MuxTransport::spawn::<8, _>(
            role,
            MuxConfig::default(),
            crate::framed::LengthDelimitedMessagePipe::new(io, 1 << 20).unwrap(),
            TransportContext::default(),
        )
    };
    (spawn(Role::Client, client), spawn(Role::Server, server))
}

async fn terminal(stream: MuxStream) -> Trailer {
    use crate::transport::{RecvHalf as _, Stream as _};
    use futures::StreamExt as _;
    let (_send, mut recv) = stream.split();
    while recv.next().await.is_some() {}
    recv.trailer()
        .cloned()
        .expect("a finished stream has a trailer")
}

/// A server that has stopped accepting keeps its carrier until its last
/// in-flight stream ends. An Open that lands in that window never ran, and
/// the client must learn that before the carrier closes: the refusal is the
/// only word it gets, so it marks the carrier closed for new streams.
#[tokio::test]
async fn an_open_after_the_acceptor_is_gone_is_refused_and_closes_the_carrier() {
    let (client, server) = connected_pair();
    let _in_flight = client.open(1, Metadata::new()).await.unwrap();
    let held = server.accept().await.unwrap().unwrap().stream;
    drop(server);

    let read = client.open(2, Metadata::new()).await.unwrap();
    let trailer = terminal(read).await;
    assert_eq!(trailer.status, WireCode::Refused);
    assert!(
        client.is_closed(),
        "a refused stream leaves no carrier to send the next request on"
    );
    drop(held);
    client.closed().await;
}

/// A handler that drops a request it was given cancels that stream alone;
/// the carrier stays open for the next request.
#[tokio::test]
async fn a_live_handler_s_cancellation_leaves_the_carrier_open() {
    let (client, server) = connected_pair();
    let read = client.open(2, Metadata::new()).await.unwrap();
    let accepted = server.accept().await.unwrap().unwrap().stream;
    drop(crate::transport::Stream::split(accepted));
    let trailer = terminal(read).await;
    assert_eq!(trailer.status, WireCode::Cancelled);
    assert!(!client.is_closed());
}

/// An Open the server had queued but not yet accepted when its acceptor went
/// away never ran either. It is refused rather than left waiting for the
/// carrier to end.
#[tokio::test]
async fn a_queued_open_whose_acceptor_goes_away_is_refused() {
    use crate::transport::{SendHalf as _, Stream as _};
    use futures::StreamExt as _;
    let (client, server) = connected_pair();
    let (_held_send, mut held_recv) = server.open(1, Metadata::new()).await.unwrap().split();
    let (mut probe, _probe_recv) = client.accept().await.unwrap().unwrap().stream.split();
    let queued = client.open(2, Metadata::new()).await.unwrap();
    // The server reads this body only after the Open sent before it, so the
    // Open is now in its queue, unaccepted.
    probe
        .send_body(Bytes::from_static(b"after the open"))
        .await
        .unwrap();
    held_recv.next().await.unwrap().unwrap();

    drop(server);
    drop((_held_send, held_recv));
    let trailer = terminal(queued).await;
    assert_eq!(trailer.status, WireCode::Refused);
    assert!(client.is_closed());
}

/// A command sent while the driver exits can be left in its channel,
/// neither served nor dropped, for as long as any sender lives: the
/// channel's close and drain can run between a send's check that it is open
/// and its push. Once the driver is gone no reply is coming, so a caller
/// must not wait for one. Holding the command after closing the channel
/// stands in for that race.
#[tokio::test]
async fn a_command_stranded_by_the_exiting_driver_fails_instead_of_waiting() {
    use crate::transport::{SendHalf as _, Stream as _};
    use std::task::Poll;

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
    let (_inbound_tx, inbound_rx) = mpsc::channel(1);
    let transport = MuxTransport {
        cmd_tx: cmd_tx.clone(),
        refused: Default::default(),
        inbound_rx: Arc::new(Mutex::new(inbound_rx)),
        context: TransportContext::default(),
    };
    let (_recv_tx, recv_rx) = mpsc::unbounded_channel();
    let (_trailer_tx, trailer_rx) = oneshot::channel();
    let key = StreamKey {
        stream_id: 1,
        generation: 0,
    };
    let (mut send, _recv) = MuxStream::new(key, cmd_tx, recv_rx, trailer_rx).split();

    let open = transport.open(1, Metadata::new());
    let body = send.send_body(Bytes::from_static(b"body"));
    tokio::pin!(open, body);
    assert!(futures::poll!(&mut open).is_pending());
    assert!(futures::poll!(&mut body).is_pending());
    let stranded = [cmd_rx.try_recv().unwrap(), cmd_rx.try_recv().unwrap()];
    drop(cmd_rx);

    assert!(matches!(
        futures::poll!(&mut open),
        Poll::Ready(Err(MuxTransportError::Closed))
    ));
    assert!(matches!(
        futures::poll!(&mut body),
        Poll::Ready(Err(crate::mux::MuxStreamError::Closed))
    ));
    drop(stranded);
}

/// A queued stream can outlive its queue: tokio closes and drains a dropped
/// receiver, and a send that took its permit before the close can push after
/// the drain. Such a stream must not keep the carrier up, or the carrier
/// never ends and its caller waits for ever. Taking the stream out of the
/// queue before the transport drops stands in for that race.
#[tokio::test]
async fn a_stream_stranded_in_the_queue_does_not_keep_its_carrier_up() {
    use crate::transport::{SendHalf as _, Stream as _};
    use futures::StreamExt as _;
    let (client, server) = connected_pair();
    let (_held_send, mut held_recv) = server.open(1, Metadata::new()).await.unwrap().split();
    let (mut probe, _probe_recv) = client.accept().await.unwrap().unwrap().stream.split();
    let stranded_call = client.open(2, Metadata::new()).await.unwrap();
    // The server reads this body only after the Open sent before it.
    probe
        .send_body(Bytes::from_static(b"after the open"))
        .await
        .unwrap();
    held_recv.next().await.unwrap().unwrap();
    let stranded = server.inbound_rx.lock().await.try_recv().unwrap();

    let owners = server.cmd_tx.downgrade();
    drop(server);
    drop((_held_send, held_recv));
    assert!(
        owners.upgrade().is_none(),
        "a stream nobody accepted owns no part of the carrier"
    );
    // The driver ends, so the client learns the carrier is gone.
    client.closed().await;
    let (_send, mut recv) = stranded_call.split();
    while recv.next().await.is_some() {}
    drop(stranded);
}

/// `Refused` means the peer's driver never dispatched the stream, and a
/// client retries on it. A handler, which ran, cannot say it: its own reset
/// or trailer reads `Cancelled`. A peer whose End says `Refused` anyway is
/// not believed, and the carrier stays open.
#[tokio::test]
async fn only_a_reset_before_dispatch_says_refused() {
    use crate::framed::LengthDelimitedMessagePipe;
    use crate::transport::Stream as _;

    // A handler that tries to refuse after it ran.
    let (client, server) = connected_pair();
    let call = client.open(1, Metadata::new()).await.unwrap();
    let mut handled = server.accept().await.unwrap().unwrap().stream;
    handled.reset(WireCode::Refused);
    assert_eq!(terminal(call).await.status, WireCode::Cancelled);
    let call = client.open(1, Metadata::new()).await.unwrap();
    let handled = server.accept().await.unwrap().unwrap().stream;
    let (mut send, _recv) = handled.split();
    crate::transport::SendHalf::close_send(
        &mut send,
        Some(Trailer::from_status(WireCode::Refused, "after running")),
    )
    .await
    .unwrap();
    assert_eq!(terminal(call).await.status, WireCode::Cancelled);
    assert!(!client.is_closed());

    // A peer that writes the End frame itself.
    let (near, far) = tokio::io::duplex(1 << 20);
    let client = MuxTransport::spawn::<8, _>(
        Role::Client,
        MuxConfig::default(),
        LengthDelimitedMessagePipe::new(near, 1 << 20).unwrap(),
        TransportContext::default(),
    );
    let mut peer = LengthDelimitedMessagePipe::new(far, 1 << 20).unwrap();
    let call = client.open(1, Metadata::new()).await.unwrap();
    let open = peer.recv_message().await.unwrap().unwrap();
    let key = decode_keyed_frame(&open).unwrap().key;
    peer.send_message(encode_keyed_frame(
        key,
        &Frame::End(EndFrame {
            status: WireCode::Refused,
            trailer: Trailer::from_status(WireCode::Refused, "after running"),
        }),
    ))
    .await
    .unwrap();
    assert_eq!(terminal(call).await.status, WireCode::Internal);
    assert!(!client.is_closed());
}

/// The ordinary teardown: no handler stream is left when the server drops
/// its transport, so the transport's own sender is the carrier's last. The
/// queue must drain, refusing what it holds, while that sender still lives;
/// otherwise the client sees a close and a plain call fails, not retries.
#[tokio::test]
async fn a_queued_open_is_refused_when_the_transport_is_the_last_owner() {
    use crate::transport::{SendHalf as _, Stream as _};
    use futures::StreamExt as _;
    let (client, server) = connected_pair();
    let (held_send, mut held_recv) = server.open(1, Metadata::new()).await.unwrap().split();
    let (mut probe, _probe_recv) = client.accept().await.unwrap().unwrap().stream.split();
    let queued = client.open(2, Metadata::new()).await.unwrap();
    // The server reads this body only after the Open sent before it, so the
    // Open is now in its queue, unaccepted.
    probe
        .send_body(Bytes::from_static(b"after the open"))
        .await
        .unwrap();
    held_recv.next().await.unwrap().unwrap();

    drop((held_send, held_recv));
    drop(server);
    let trailer = terminal(queued).await;
    assert_eq!(trailer.status, WireCode::Refused);
    assert!(client.is_closed());
}
