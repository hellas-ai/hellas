use super::*;
use crate::frame::{CreditFrame, EndFrame, Frame, OpenFrame};
use crate::metadata::Trailer;
use crate::mux::{
    MuxRecvHalf, MuxSendHalf, SendBodyOutcome, StreamKey, decode_keyed_frame, encode_keyed_frame,
};
use crate::transport::{RecvHalf as _, SendHalf as _, Stream as _};
use futures::StreamExt as _;

struct TestPipe {
    recv_rx: mpsc::UnboundedReceiver<Bytes>,
    sent: Option<mpsc::UnboundedSender<Bytes>>,
    dropped: Option<oneshot::Sender<()>>,
}

impl MessagePipe for TestPipe {
    type SendError = std::io::Error;
    type RecvError = std::io::Error;
    async fn send_message(&mut self, bytes: Bytes) -> Result<(), Self::SendError> {
        if let Some(sent) = &self.sent {
            let _ = sent.send(bytes);
        }
        Ok(())
    }
    async fn recv_message(&mut self) -> Result<Option<Bytes>, Self::RecvError> {
        Ok(self.recv_rx.recv().await)
    }
}

impl Drop for TestPipe {
    fn drop(&mut self) {
        if let Some(d) = self.dropped.take() {
            let _ = d.send(());
        }
    }
}

fn fr(slot: SlotIndex, g: u16, f: Frame) -> Bytes {
    encode_keyed_frame(StreamKey::new(slot, g), &f)
}

fn open_fr(slot: SlotIndex, g: u16, method_id: u32) -> Bytes {
    let headers = Metadata::new();
    fr(slot, g, Frame::Open(OpenFrame { method_id, headers }))
}

type DriverParts = (
    MuxDriver<8, TestPipe>,
    mpsc::UnboundedSender<Command>,
    mpsc::Receiver<Queued>,
    mpsc::UnboundedReceiver<Bytes>,
);

fn driver(role: Role, stream_window: u32) -> DriverParts {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (inbound_tx, inbound_rx) = mpsc::channel(4);
    let (_wtx, recv_rx) = mpsc::unbounded_channel();
    let (stx, srx) = mpsc::unbounded_channel();
    let d = MuxDriver::<8, _> {
        mux: Multiplexer::new(role, MuxConfig { stream_window }),
        pipe: TestPipe {
            recv_rx,
            sent: Some(stx),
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
    (d, cmd_tx, inbound_rx, srx)
}

fn pair() -> (MuxTransport, MuxTransport) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let sp = |r, io| {
        let p = crate::framed::LengthDelimitedMessagePipe::new(io, 1 << 20).unwrap();
        MuxTransport::spawn::<8, _>(r, MuxConfig::default(), p, TransportContext::default())
    };
    (sp(Role::Client, a), sp(Role::Server, b))
}

async fn term(stream: MuxStream) -> Trailer {
    let (_s, mut r) = stream.split();
    while r.next().await.is_some() {}
    r.trailer().cloned().unwrap()
}

async fn queued_pair() -> (
    MuxTransport,
    MuxTransport,
    MuxStream,
    (MuxSendHalf, MuxRecvHalf),
    (MuxSendHalf, MuxRecvHalf),
) {
    let (c, s) = pair();
    let (hs, mut hr) = s.open(1, Metadata::new()).await.unwrap().split();
    let (mut p, pr) = c.accept().await.unwrap().unwrap().stream.split();
    let q = c.open(2, Metadata::new()).await.unwrap();
    p.send_body(Bytes::from_static(b"sync")).await.unwrap();
    hr.next().await.unwrap().unwrap();
    (c, s, q, (hs, hr), (p, pr))
}

#[tokio::test]
async fn a_finished_stream_s_reset_cannot_cancel_the_slot_s_next_tenant() {
    let (mut d, cmd_tx, mut in_rx, mut sent_rx) = driver(Role::Server, 6);
    d.handle_inbound(open_fr(0, 1, 7)).await;
    let (_s1, r1) = in_rx.try_recv().unwrap().accept(&cmd_tx).stream.split();
    d.handle_inbound(fr(0, 1, Frame::Body(Bytes::from_static(b"one"))))
        .await;
    let end = Frame::End(EndFrame {
        status: WireCode::Ok,
        trailer: Trailer::ok(),
    });
    d.handle_inbound(fr(0, 1, end)).await;
    let (reply, _) = oneshot::channel();
    let cls = Command::CloseSend {
        authority: None,
        key: StreamKey::new(0, 1),
        trailer: None,
        reply,
    };
    d.handle_command(cls).await;
    assert!(d.flush_outbound().await);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    {
        let mut r1 = std::pin::pin!(r1);
        let p = futures_core::Stream::poll_next(r1.as_mut(), &mut cx);
        assert!(matches!(p, std::task::Poll::Ready(Some(Ok(b))) if &b[..] == b"one"));
    }
    d.handle_inbound(open_fr(0, 2, 9)).await;
    let (_s2, r2) = in_rx.try_recv().unwrap().accept(&cmd_tx).stream.split();
    d.handle_inbound(fr(0, 2, Frame::Body(Bytes::from_static(b"two"))))
        .await;
    while sent_rx.try_recv().is_ok() {}
    let stale_credit = d.cmd_rx.try_recv().unwrap();
    d.handle_command(stale_credit).await;
    let stale_rst = d.cmd_rx.try_recv().unwrap();
    assert!(
        matches!(stale_rst, Command::Reset { key, code } if key == StreamKey::new(0, 1) && code == WireCode::Cancelled)
    );
    d.handle_command(stale_rst).await;
    assert!(d.flush_outbound().await && sent_rx.try_recv().is_err());
    let mut r2 = std::pin::pin!(r2);
    let p = futures_core::Stream::poll_next(r2.as_mut(), &mut cx);
    assert!(matches!(p, std::task::Poll::Ready(Some(Ok(b))) if &b[..] == b"two"));
    let fresh = d.cmd_rx.try_recv().unwrap();
    d.handle_command(fresh).await;
    assert!(d.flush_outbound().await);
    let c = decode_keyed_frame(&sent_rx.try_recv().unwrap()).unwrap();
    assert_eq!(c.key, StreamKey::new(0, 2));
    assert!(matches!(c.frame, Frame::Credit(f) if f.additional_bytes == 3));
}

#[tokio::test]
async fn credit_resume_queue_bound_and_owner_drop() {
    let (mut d, _, _, _) = driver(Role::Client, 8);
    let slot = d.mux.open(7, Metadata::new()).unwrap();
    d.mux.next_outbound().unwrap();
    let ok = d.mux.try_send_body(slot, Bytes::from_static(b"123456"));
    assert!(matches!(ok, Ok(SendBodyOutcome::Accepted)));
    d.mux.next_outbound().unwrap();
    let (tx, mut rx) = oneshot::channel();
    d.start_send(slot, Bytes::from_static(b"abcdef"), tx);
    assert!(matches!(
        rx.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let cr = Frame::Credit(CreditFrame {
        additional_bytes: 6,
    });
    d.handle_inbound(fr(slot, 1, cr)).await;
    assert!(rx.await.unwrap().is_ok());

    let (mut srv, cmd_tx, mut in_rx, mut sent_rx) =
        driver(Role::Server, MuxConfig::default().stream_window);
    let rst = Frame::Reset(crate::ResetFrame {
        code: WireCode::Cancelled,
    });
    for g in 1..=12 {
        srv.handle_inbound(open_fr(0, g, 7)).await;
        assert!(srv.flush_outbound().await);
        srv.handle_inbound(fr(0, g, rst.clone())).await;
        assert!(srv.flush_outbound().await);
    }
    assert_eq!(in_rx.len(), 4);
    let is_exh = |b: &Bytes| matches!(decode_keyed_frame(b).unwrap().frame, Frame::Reset(r) if r.code == WireCode::ResourceExhausted);
    assert_eq!(
        std::iter::from_fn(|| sent_rx.try_recv().ok())
            .filter(is_exh)
            .count(),
        8
    );
    for _ in 0..4 {
        drop(in_rx.try_recv().unwrap().accept(&cmd_tx));
    }
    srv.handle_inbound(open_fr(0, 13, 99)).await;
    assert_eq!(in_rx.try_recv().unwrap().accept(&cmd_tx).method_id, 99);

    let (_wtx, recv_rx) = mpsc::unbounded_channel();
    let (dtx, drx) = oneshot::channel();
    let pipe = TestPipe {
        recv_rx,
        sent: None,
        dropped: Some(dtx),
    };
    drop(MuxTransport::spawn::<8, _>(
        Role::Client,
        MuxConfig::default(),
        pipe,
        TransportContext::default(),
    ));
    drx.await.unwrap();
}

#[tokio::test]
async fn acceptor_teardown_and_refusal_semantics() {
    let (c, s) = pair();
    let _in_flight = c.open(1, Metadata::new()).await.unwrap();
    let held = s.accept().await.unwrap().unwrap().stream;
    drop(s);
    assert_eq!(
        term(c.open(2, Metadata::new()).await.unwrap()).await.status,
        WireCode::Refused
    );
    assert!(c.is_closed());
    drop(held);
    c.closed().await;

    let (c, s) = pair();
    let read = c.open(2, Metadata::new()).await.unwrap();
    drop(s.accept().await.unwrap().unwrap().stream.split());
    assert_eq!(term(read).await.status, WireCode::Cancelled);
    assert!(!c.is_closed());

    for srv_first in [true, false] {
        let (c, s, q, h, _p) = queued_pair().await;
        if srv_first {
            drop(s);
            drop(h);
        } else {
            drop(h);
            drop(s);
        }
        assert_eq!(term(q).await.status, WireCode::Refused);
        assert!(c.is_closed());
    }

    let (c, s, call, h, _p) = queued_pair().await;
    let stranded = s.inbound_rx.lock().await.try_recv().unwrap();
    let owners = s.cmd_tx.downgrade();
    drop((s, h));
    assert!(owners.upgrade().is_none());
    c.closed().await;
    let (_s, mut r) = call.split();
    while r.next().await.is_some() {}
    drop(stranded);
}

#[tokio::test]
async fn stranded_commands_and_refused_after_dispatch() {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
    let (_itx, irx) = mpsc::channel(1);
    let t = MuxTransport {
        cmd_tx: cmd_tx.clone(),
        refused: Default::default(),
        inbound_rx: Arc::new(Mutex::new(irx)),
        context: TransportContext::default(),
    };
    let (_rtx, rrx) = mpsc::unbounded_channel();
    let (_ttx, trx) = oneshot::channel();
    let (mut send, _recv) = MuxStream::new(StreamKey::new(1, 0), cmd_tx, rrx, trx).split();
    let (open, body) = (
        t.open(1, Metadata::new()),
        send.send_body(Bytes::from_static(b"body")),
    );
    tokio::pin!(open, body);
    assert!(futures::poll!(&mut open).is_pending() && futures::poll!(&mut body).is_pending());
    let stranded = [cmd_rx.try_recv().unwrap(), cmd_rx.try_recv().unwrap()];
    drop(cmd_rx);
    assert!(matches!(
        futures::poll!(&mut open),
        std::task::Poll::Ready(Err(MuxTransportError::Closed))
    ));
    assert!(matches!(
        futures::poll!(&mut body),
        std::task::Poll::Ready(Err(crate::mux::MuxStreamError::Closed))
    ));
    drop(stranded);

    let (c, s) = pair();
    let call = c.open(1, Metadata::new()).await.unwrap();
    s.accept()
        .await
        .unwrap()
        .unwrap()
        .stream
        .reset(WireCode::Refused);
    assert_eq!(term(call).await.status, WireCode::Cancelled);
    let call = c.open(1, Metadata::new()).await.unwrap();
    let (mut send, _r) = s.accept().await.unwrap().unwrap().stream.split();
    let tr = Trailer::from_status(WireCode::Refused, "after");
    send.close_send(Some(tr.clone())).await.unwrap();
    assert_eq!(term(call).await.status, WireCode::Cancelled);
    assert!(!c.is_closed());

    let (near, far) = tokio::io::duplex(1 << 20);
    let p = crate::framed::LengthDelimitedMessagePipe::new(near, 1 << 20).unwrap();
    let c = MuxTransport::spawn::<8, _>(
        Role::Client,
        MuxConfig::default(),
        p,
        TransportContext::default(),
    );
    let mut peer = crate::framed::LengthDelimitedMessagePipe::new(far, 1 << 20).unwrap();
    let call = c.open(1, Metadata::new()).await.unwrap();
    let key = decode_keyed_frame(&peer.recv_message().await.unwrap().unwrap())
        .unwrap()
        .key;
    let end = Frame::End(EndFrame {
        status: WireCode::Refused,
        trailer: tr,
    });
    peer.send_message(encode_keyed_frame(key, &end))
        .await
        .unwrap();
    assert_eq!(term(call).await.status, WireCode::Internal);
    assert!(!c.is_closed());
}
