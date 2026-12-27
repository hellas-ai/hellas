use super::*;

fn pair<const N: usize>(w: u32) -> (Multiplexer<N>, Multiplexer<N>) {
    let c = MuxConfig { stream_window: w };
    (
        Multiplexer::new(Role::Client, c),
        Multiplexer::new(Role::Server, c),
    )
}

fn drain<const N: usize>(from: &mut Multiplexer<N>, to: &mut Multiplexer<N>) -> Vec<Event> {
    let mut ev = Vec::new();
    while let Some(b) = from.next_outbound() {
        ev.extend(to.recv(&b).unwrap());
    }
    ev
}

fn send<const N: usize>(m: &mut Multiplexer<N>, s: SlotIndex, b: &'static [u8]) {
    let r = m.try_send_body(s, Bytes::from_static(b));
    assert!(matches!(r, Ok(SendBodyOutcome::Accepted)));
}

#[test]
fn roundtrip_parity_reset_and_stale_gen() {
    let (mut c, mut s) = pair::<32>(MuxConfig::default().stream_window);
    assert_eq!(s.open(1, Metadata::new()).unwrap(), 1);
    let slot = c.open(0xCAFEBABE, Metadata::new()).unwrap();
    assert_eq!(slot, 0);
    let ev = drain(&mut c, &mut s);
    assert!(matches!(
        ev[..],
        [Event::NewIncomingStream {
            slot: 0,
            method_id: 0xCAFEBABE,
            ..
        }]
    ));
    send(&mut c, slot, b"hello");
    let ev = drain(&mut c, &mut s);
    assert!(
        matches!(ev[..], [Event::BodyChunk { slot: 0, ref payload }] if &payload[..] == b"hello")
    );
    c.close_send(slot, None).unwrap();
    assert!(matches!(
        drain(&mut c, &mut s)[..],
        [Event::EndStream { slot: 0, .. }]
    ));

    c.reset(slot, WireCode::Cancelled);
    let rst = c.next_outbound().unwrap();
    let dec = decode_keyed_frame(&rst).unwrap();
    assert_eq!(dec.key.stream_id, slot);
    assert!(matches!(dec.frame, Frame::Reset(r) if r.code == WireCode::Cancelled));
    s.recv(&rst).unwrap();
    let _ = c.next_outbound();
    let s1 = c.open(2, Metadata::new()).unwrap();
    assert_eq!(s1, slot);
    drain(&mut c, &mut s);
    send(&mut c, s1, b"x");
    let stale = c.next_outbound().unwrap();
    c.reset(s1, WireCode::Cancelled);
    drain(&mut c, &mut s);
    assert_eq!(c.open(3, Metadata::new()).unwrap(), s1);
    drain(&mut c, &mut s);
    assert!(s.recv(&stale).unwrap().is_empty());
}

#[test]
fn credit_and_half_closed_flow_control() {
    let (mut c, mut s) = pair::<8>(8);
    let id = c.open(7, Metadata::new()).unwrap();
    drain(&mut c, &mut s);
    send(&mut c, id, b"123456");
    let ev = drain(&mut c, &mut s);
    assert!(matches!(ev[..], [Event::BodyChunk { ref payload, .. }] if &payload[..] == b"123456"));
    assert!(s.next_outbound().is_none());
    let blk = c.try_send_body(id, Bytes::from_static(b"abcdef"));
    assert!(matches!(blk, Ok(SendBodyOutcome::Blocked(_))));
    s.consume_body(id, 6).unwrap();
    let cr = s.next_outbound().unwrap();
    let f = decode_keyed_frame(&cr).unwrap().frame;
    assert!(matches!(f, Frame::Credit(x) if x.additional_bytes == 6));
    c.recv(&cr).unwrap();
    send(&mut c, id, b"abcdef");
    c.close_send(id, None).unwrap();
    drain(&mut c, &mut s);

    send(&mut s, id, b"response");
    drain(&mut s, &mut c);
    let blk = s.try_send_body(id, Bytes::from_static(b"next"));
    assert!(matches!(blk, Ok(SendBodyOutcome::Blocked(_))));
    c.consume_body(id, 8).unwrap();
    assert!(matches!(
        drain(&mut c, &mut s)[..],
        [Event::PeerCredit { .. }]
    ));
    send(&mut s, id, b"next");
    drain(&mut s, &mut c);
    c.reset(id, WireCode::Cancelled);
    let ev = drain(&mut c, &mut s);
    assert!(matches!(ev[..], [Event::ResetStream { code, .. }] if code == WireCode::Cancelled));
    assert!(s.try_send_body(id, Bytes::from_static(b"late")).is_err());
}

#[test]
fn sec_crypto_sec_01_unread_body_cap_and_consume_accounting() {
    let mut s = Multiplexer::<8>::new(Role::Server, MuxConfig { stream_window: 64 });
    let enc = |g, f| encode_keyed_frame(StreamKey::new(0, g), &f);
    let open = Frame::Open(OpenFrame {
        method_id: 7,
        headers: Metadata::new(),
    });
    let e1 = enc(1, Frame::Body(Bytes::new()));
    let b4 = enc(2, Frame::Body(Bytes::from_static(b"abcd")));
    s.recv(&enc(1, open.clone())).unwrap();
    for _ in 0..256 {
        assert!(matches!(
            s.recv(&e1).unwrap()[..],
            [Event::BodyChunk { .. }]
        ));
    }
    let ev = s.recv(&e1).unwrap();
    assert!(
        matches!(ev[..], [Event::ResetStream { code, .. }] if code == WireCode::ResourceExhausted)
    );
    s.recv(&enc(2, open)).unwrap();
    s.recv(&b4).unwrap();
    assert!(s.consume_bodies(0, 1, 3).is_err() && s.consume_bodies(0, 2, 4).is_err());
    assert!(s.consume_body(0, 4).is_ok() && s.next_outbound().is_some());
    assert!(s.consume_body(0, 0).is_err());
}
