//! Byte-level canonical encoding tests.

#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::indexing_slicing)] // tests may index; the panic-freedom lock targets src

mod support;

use hellas_kernel::Side;
use hellas_kernel::{
    Auth, Authority, BlockHeight, BufferWriter, Coin, CoinId, Decode, DecodeError, EdgeId, Encode,
    Fees, Funding, Key, List, MAX_EDGE_INPUTS, MAX_EDGE_OUTPUTS, MAX_PARTY_INPUTS,
    MAX_WEBAUTHN_DATA_LENGTH, Parties, PartyAuth, PartyKeys, PayloadHash, Payout, Proof,
    ProtocolCode, Reshape, Sig, Terms, TermsHash, Tx, WebAuthnAssertion, WebAuthnData, Writer,
};

const NETWORK: hellas_kernel::NetworkId = match hellas_kernel::NetworkId::new("hellas-kernel-test")
{
    Some(network) => network,
    None => panic!("literal is a legal network id"),
};

const fn key(byte: u8) -> Key {
    Key::from_bytes([byte; Key::LENGTH])
}

const fn funding() -> Funding {
    let maker = List::take(
        [CoinId::from_bytes([0x11; CoinId::LENGTH]); MAX_PARTY_INPUTS],
        2,
    );
    let taker = List::take(
        [CoinId::from_bytes([0x22; CoinId::LENGTH]); MAX_PARTY_INPUTS],
        1,
    );
    Funding::new(maker, taker)
}

fn payouts() -> List<Payout, MAX_EDGE_OUTPUTS> {
    let mut payouts = [Payout::default(); MAX_EDGE_OUTPUTS];
    payouts[0] = Payout::new(key(0x31), 41);
    payouts[1] = Payout::new(key(0x32), 59);
    List::take(payouts, 2)
}

fn terms() -> Terms {
    Terms::basic(
        ProtocolCode::new(7),
        Parties::new(PartyKeys::sole(key(0x31)), PartyKeys::sole(key(0x32))),
        BlockHeight::new(101),
        payouts(),
    )
}

const fn native_auth(byte: u8) -> Auth {
    Auth::native(Sig::from_bytes([byte; Sig::LENGTH]))
}

const fn webauthn_assertion() -> WebAuthnAssertion {
    let data: WebAuthnData = List::take([0x55; MAX_WEBAUTHN_DATA_LENGTH], 5);
    WebAuthnAssertion::new([1; 32], [2; 32], [3; 32], [4; 32], data)
}

struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    const fn next_u64(&mut self) -> u64 {
        let mut value = self.state;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.state = value;
        value
    }

    const fn next_u8(&mut self) -> u8 {
        self.next_u64().to_le_bytes()[0]
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for byte in buf {
            *byte = self.next_u8();
        }
    }
}

fn assert_canonical_round_trip<T>(value: &T, buf: &mut [u8])
where
    T: Clone + core::fmt::Debug + Decode + Encode + PartialEq,
{
    let written = value.write_to(buf);
    assert_eq!(written, value.encoded_size());
    assert!(written <= T::MAX_ENCODED_SIZE);
    assert!(written < buf.len());

    let (decoded, consumed) = T::decode(&buf[..written]).expect("canonical value decodes");
    assert_eq!(decoded, value.clone());
    assert_eq!(consumed, written);
    assert_eq!(T::decode_exact(&buf[..written]), Ok(value.clone()));

    for end in 0..written {
        assert!(
            T::decode_exact(&buf[..end]).is_err(),
            "truncated value unexpectedly decoded at {end} bytes",
        );
    }

    buf[written] = 0xa5;
    assert_eq!(
        T::decode_exact(&buf[..=written]),
        Err(DecodeError::TrailingBytes { remaining: 1 }),
    );
}

#[test]
fn buffer_writer_appends_and_tracks_position() {
    let mut buf = [0xff; 8];
    let mut writer = BufferWriter::new(&mut buf);

    writer.write(&[1, 2]);
    assert_eq!(writer.position(), 2);
    writer.write(&[3, 4, 5]);
    assert_eq!(writer.position(), 5);

    assert_eq!(&buf[..5], &[1, 2, 3, 4, 5]);
    assert_eq!(&buf[5..], &[0xff, 0xff, 0xff]);
}

#[test]
fn primitive_numbers_encode_big_endian_and_decode_exact_sizes() {
    let mut buf = [0; 8];

    assert_eq!(7_u8.encoded_size(), 1);
    assert_eq!(7_u8.write_to(&mut buf), 1);
    assert_eq!(buf[0], 7);
    assert_eq!(u8::decode(&buf[..1]), Ok((7, 1)));
    assert_eq!(
        u8::decode(&[]),
        Err(DecodeError::InsufficientBytes { needed: 1, got: 0 }),
    );

    assert_eq!(0x0102_u16.encoded_size(), 2);
    assert_eq!(0x0102_u16.write_to(&mut buf), 2);
    assert_eq!(&buf[..2], &[1, 2]);
    assert_eq!(u16::decode(&buf[..2]), Ok((0x0102, 2)));
    assert_eq!(
        u16::decode(&buf[..1]),
        Err(DecodeError::InsufficientBytes { needed: 2, got: 1 }),
    );

    assert_eq!(0x0102_0304_u32.encoded_size(), 4);
    assert_eq!(0x0102_0304_u32.write_to(&mut buf), 4);
    assert_eq!(&buf[..4], &[1, 2, 3, 4]);
    assert_eq!(u32::decode(&buf[..4]), Ok((0x0102_0304, 4)));
    assert_eq!(
        u32::decode(&buf[..3]),
        Err(DecodeError::InsufficientBytes { needed: 4, got: 3 }),
    );

    assert_eq!(0x0102_0304_0506_0708_u64.encoded_size(), 8);
    assert_eq!(0x0102_0304_0506_0708_u64.write_to(&mut buf), 8);
    assert_eq!(&buf, &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(u64::decode(&buf), Ok((0x0102_0304_0506_0708, 8)));
    assert_eq!(
        u64::decode(&buf[..7]),
        Err(DecodeError::InsufficientBytes { needed: 8, got: 7 }),
    );

    assert_eq!(2_usize.encoded_size(), 8);
    assert_eq!(2_usize.write_to(&mut buf), 8);
    assert_eq!(&buf, &[0, 0, 0, 0, 0, 0, 0, 2]);
    assert_eq!(usize::decode(&buf), Ok((2, 8)));
}

#[test]
fn u16_round_trips_across_byte_boundaries() {
    // 255→256 is where the low byte carries into the high one, and 65535
    // is where the type itself runs out. A fixed-width big-endian codec
    // must be indifferent to both.
    for value in [0_u16, 1, 255, 256, 65535] {
        let mut buf = [0; <u16 as Encode>::MAX_ENCODED_SIZE + 1];
        assert_canonical_round_trip(&value, &mut buf);
    }

    let mut buf = [0; 2];
    assert_eq!(256_u16.write_to(&mut buf), 2);
    assert_eq!(&buf, &[1, 0]);
    assert_eq!(u16::MAX.write_to(&mut buf), 2);
    assert_eq!(&buf, &[0xff, 0xff]);
}

#[test]
fn list_encoding_round_trips_length_prefix_and_live_entries() {
    let list: List<u32, 4> = List::new([0x0102_0304, 0x0506_0708, 0, 0], 2).unwrap();
    let mut buf = [0; <List<u32, 4> as Encode>::MAX_ENCODED_SIZE];

    let written = list.write_to(&mut buf);

    assert_eq!(list.encoded_size(), 8 + 2 * 4);
    assert_eq!(written, list.encoded_size());
    assert_eq!(&buf[..8], &[0, 0, 0, 0, 0, 0, 0, 2]);
    assert_eq!(&buf[8..12], &[1, 2, 3, 4]);
    assert_eq!(&buf[12..16], &[5, 6, 7, 8]);

    let (decoded, consumed) = List::<u32, 4>::decode(&buf[..written]).unwrap();
    assert_eq!(consumed, written);
    assert_eq!(decoded.as_slice(), &[0x0102_0304, 0x0506_0708]);

    assert_eq!(
        List::<u32, 1>::decode(&buf[..written]),
        Err(DecodeError::InvalidLength { got: 2, max: 1 }),
    );
    assert_eq!(
        List::<u32, 4>::decode(&buf[..written - 1]),
        Err(DecodeError::InsufficientBytes { needed: 4, got: 3 }),
    );
}

#[test]
fn empty_list_encodes_as_only_the_zero_length_and_decodes_exactly() {
    let list: List<CoinId, MAX_PARTY_INPUTS> = List::empty(CoinId::from_bytes([0; CoinId::LENGTH]));
    let mut buf = [0xff; <List<CoinId, MAX_PARTY_INPUTS> as Encode>::MAX_ENCODED_SIZE];

    let written = list.write_to(&mut buf);

    assert_eq!(written, <usize as Encode>::MAX_ENCODED_SIZE);
    assert_eq!(&buf[..written], &[0; <usize as Encode>::MAX_ENCODED_SIZE]);
    assert!(buf[written..].iter().all(|byte| *byte == 0xff));
    let encoded = &buf[..written];
    let (decoded, consumed) = List::<CoinId, MAX_PARTY_INPUTS>::decode(encoded).unwrap();
    assert!(decoded.is_empty());
    assert_eq!(consumed, <usize as Encode>::MAX_ENCODED_SIZE);
    assert_eq!(
        List::<CoinId, MAX_PARTY_INPUTS>::decode_exact(encoded),
        Ok(list),
    );
}

#[test]
fn payout_encoding_round_trips_owner_value_and_consumed_size() {
    let owner = Key::from_bytes([0xab; Key::LENGTH]);
    let payout = Payout::new(owner, 0x0102_0304_0506_0708);
    let mut buf = [0; Payout::MAX_ENCODED_SIZE];

    let written = payout.write_to(&mut buf);

    // Envelope, owner, an absent delegate's one zero byte, value.
    let undelegated = 2 + Key::LENGTH + 1 + 8;
    assert_eq!(payout.encoded_size(), undelegated);
    assert_eq!(written, undelegated);
    assert_eq!(&buf[..2], &[1, 7]);
    assert_eq!(&buf[2..2 + Key::LENGTH], owner.as_bytes());
    assert_eq!(buf[2 + Key::LENGTH], 0);
    assert_eq!(
        &buf[3 + Key::LENGTH..undelegated],
        &[1, 2, 3, 4, 5, 6, 7, 8]
    );

    let (decoded, consumed) = Payout::decode(&buf).expect("canonical payout decodes");
    assert_eq!(decoded, payout);
    assert_eq!(consumed, undelegated);

    assert_eq!(
        Payout::decode(&buf[..undelegated - 1]),
        Err(DecodeError::InsufficientBytes { needed: 8, got: 7 }),
    );

    // Plain delegation keeps its original tag and key encoding.
    let delegate = Key::from_bytes([0xcd; Key::LENGTH]);
    let delegated = Payout::delegated(owner, Some(delegate), 9);
    let written = delegated.write_to(&mut buf);
    assert_eq!(written, undelegated + Key::LENGTH);
    assert_eq!(buf[2 + Key::LENGTH], 1);
    assert_eq!(
        &buf[3 + Key::LENGTH..3 + 2 * Key::LENGTH],
        delegate.as_bytes()
    );
    assert_eq!(Payout::decode_exact(&buf[..written]), Ok(delegated));

    let scoped = Payout::with_delegation(
        owner,
        hellas_kernel::CoinDelegation::Scoped(
            delegate,
            hellas_kernel::DepositScope {
                max_deposit: 2,
                max_award: 1,
                remainder: PayloadHash::from_bytes([0; 32]),
                max_job_price: 17,
                expiry: BlockHeight::new(31),
            },
        ),
        9,
    );
    let written = scoped.write_to(&mut buf);
    assert_eq!(written, Payout::MAX_ENCODED_SIZE);
    assert_eq!(buf[2 + Key::LENGTH], 2);
    assert_eq!(
        &buf[3 + 2 * Key::LENGTH + 48..written],
        &[
            0, 0, 0, 0, 0, 0, 0, 17, 1, 1, 0, 0, 0, 0, 0, 0, 0, 31, 0, 0, 0, 0, 0, 0, 0, 9
        ],
    );
    assert_eq!(Payout::decode_exact(&buf[..written]), Ok(scoped));

    buf[2 + Key::LENGTH] = 3;
    assert_eq!(
        Payout::decode_exact(&buf[..written]),
        Err(DecodeError::InvalidTag { tag: 3 }),
    );
}

#[test]
fn bounded_list_of_payouts_uses_actual_live_encoded_size() {
    let owner = Key::from_bytes([0xcd; Key::LENGTH]);
    let outputs: List<Payout, MAX_EDGE_OUTPUTS> =
        List::new([Payout::new(owner, 1); MAX_EDGE_OUTPUTS], 3).unwrap();

    assert_eq!(
        outputs.encoded_size(),
        <usize as Encode>::MAX_ENCODED_SIZE + 3 * Payout::new(owner, 1).encoded_size(),
    );
}

#[test]
fn full_transaction_graph_and_persistence_values_round_trip_exactly() {
    let fees = Fees::new(1, 2, 3, 4);
    let mut fees_buf = [0; Fees::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&fees, &mut fees_buf);

    let height = BlockHeight::new(123);
    let mut height_buf = [0; BlockHeight::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&height, &mut height_buf);

    let parties = Parties::new(PartyKeys::sole(key(1)), PartyKeys::sole(key(2)));
    let mut parties_buf = [0; Parties::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&parties, &mut parties_buf);

    let funding = funding();
    let mut funding_buf = [0; Funding::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&funding, &mut funding_buf);

    let payout = Payout::new(key(3), 99);
    let mut payout_buf = [0; Payout::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&payout, &mut payout_buf);

    let assertion = webauthn_assertion();
    let mut assertion_buf = [0; WebAuthnAssertion::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&assertion, &mut assertion_buf);

    let native = native_auth(5);
    let mut native_buf = [0; Auth::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&native, &mut native_buf);

    let webauthn = Auth::webauthn(assertion);
    let mut webauthn_buf = [0; Auth::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&webauthn, &mut webauthn_buf);

    let terms = terms();
    let mut terms_buf = [0; Terms::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&terms, &mut terms_buf);

    let mutual = Proof::mutual(
        PartyAuth::owner(native_auth(7)),
        PartyAuth::owner(native_auth(8)),
    );
    let mut mutual_buf = [0; Proof::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&mutual, &mut mutual_buf);

    let timeout = Proof::timeout(terms.clone());
    let mut timeout_buf = [0; Proof::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&timeout, &mut timeout_buf);

    let open = Tx::open(
        funding,
        terms.clone(),
        PartyAuth::owner(native_auth(9)),
        PartyAuth::owner(webauthn.clone()),
    );
    let mut open_buf = [0; Tx::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&open, &mut open_buf);

    let close = Tx::close(
        EdgeId::from_bytes([0x71; EdgeId::LENGTH]),
        Proof::timeout(terms),
        payouts(),
    );
    let mut close_buf = [0; Tx::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&close, &mut close_buf);
}

#[test]
fn plain_tx_decode_accepts_trailing_bytes_but_exact_decode_rejects_them() {
    let tx = Tx::close(
        EdgeId::from_bytes([0x91; EdgeId::LENGTH]),
        Proof::timeout(terms()),
        payouts(),
    );
    let mut buf = [0; Tx::MAX_ENCODED_SIZE + 1];
    let value_length = tx.write_to(&mut buf);
    buf[value_length] = 0xa5;
    let with_trailing = &buf[..=value_length];

    let (decoded, consumed) =
        Tx::decode(with_trailing).expect("plain decode accepts trailing data");
    assert_eq!(decoded, tx);
    assert_eq!(consumed, value_length);
    assert_eq!(
        Tx::decode_exact(with_trailing),
        Err(DecodeError::TrailingBytes { remaining: 1 }),
    );
}

#[test]
fn id_and_hash_newtypes_decode_through_their_canonical_bytes() {
    let coin = CoinId::from_bytes([0x81; CoinId::LENGTH]);
    let mut coin_buf = [0; CoinId::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&coin, &mut coin_buf);

    let edge = EdgeId::from_bytes([0x82; EdgeId::LENGTH]);
    let mut edge_buf = [0; EdgeId::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&edge, &mut edge_buf);

    let terms = terms();
    let terms_hash: TermsHash = terms.hash();
    let mut terms_hash_buf = [0; TermsHash::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&terms_hash, &mut terms_hash_buf);

    let payload_hash: PayloadHash = Tx::open_hash(NETWORK, &funding(), &terms);
    let mut payload_hash_buf = [0; PayloadHash::MAX_ENCODED_SIZE + 1];
    assert_canonical_round_trip(&payload_hash, &mut payload_hash_buf);
}

#[test]
fn composite_types_have_distinct_versioned_domain_tags() {
    macro_rules! assert_tag {
        ($value:expr, $type:ty, $tag:expr) => {{
            let mut buf = [0; <$type as Encode>::MAX_ENCODED_SIZE];
            let written = $value.write_to(&mut buf);
            assert!(written >= 2);
            assert_eq!(&buf[..2], &[1, $tag]);
        }};
    }

    assert_tag!(BlockHeight::new(1), BlockHeight, 1);
    assert_tag!(Fees::ZERO, Fees, 2);
    assert_tag!(
        Parties::new(PartyKeys::sole(key(1)), PartyKeys::sole(key(2))),
        Parties,
        3
    );
    assert_tag!(funding(), Funding, 6);
    assert_tag!(Payout::new(key(3), 4), Payout, 7);
    assert_tag!(webauthn_assertion(), WebAuthnAssertion, 9);
    assert_tag!(native_auth(6), Auth, 10);
    assert_tag!(terms(), Terms, 11);
    assert_tag!(Proof::timeout(terms()), Proof, 12);
    assert_tag!(
        Tx::close(
            EdgeId::from_bytes([7; EdgeId::LENGTH]),
            Proof::timeout(terms()),
            payouts(),
        ),
        Tx,
        13
    );
}

#[test]
fn malformed_envelopes_variants_and_bounded_lengths_are_rejected() {
    let payout = Payout::new(key(1), 2);
    let mut payout_buf = [0; Payout::MAX_ENCODED_SIZE];
    payout.write_to(&mut payout_buf);
    payout_buf[0] = 2;
    assert_eq!(
        Payout::decode_exact(&payout_buf),
        Err(DecodeError::InvalidTag { tag: 2 }),
    );
    payout_buf[0] = 1;
    payout_buf[1] = 6;
    assert_eq!(
        Payout::decode_exact(&payout_buf),
        Err(DecodeError::InvalidTag { tag: 6 }),
    );

    let mut auth_buf = [0; Auth::MAX_ENCODED_SIZE];
    let auth_len = native_auth(2).write_to(&mut auth_buf);
    auth_buf[2] = 0xff;
    assert_eq!(
        Auth::decode_exact(&auth_buf[..auth_len]),
        Err(DecodeError::InvalidTag { tag: 0xff }),
    );

    let mut terms_buf = [0; Terms::MAX_ENCODED_SIZE];
    let terms_len = terms().write_to(&mut terms_buf);
    terms_buf[2] = 0xff;
    assert_eq!(
        Terms::decode_exact(&terms_buf[..terms_len]),
        Err(DecodeError::InvalidTag { tag: 0xff }),
    );

    let mut proof_buf = [0; Proof::MAX_ENCODED_SIZE];
    let proof_len = Proof::timeout(terms()).write_to(&mut proof_buf);
    proof_buf[2] = 0xff;
    assert_eq!(
        Proof::decode_exact(&proof_buf[..proof_len]),
        Err(DecodeError::InvalidTag { tag: 0xff }),
    );

    let mut tx_buf = [0; Tx::MAX_ENCODED_SIZE];
    let tx_len = Tx::close(
        EdgeId::from_bytes([3; EdgeId::LENGTH]),
        Proof::timeout(terms()),
        payouts(),
    )
    .write_to(&mut tx_buf);
    tx_buf[2] = 0xff;
    assert_eq!(
        Tx::decode_exact(&tx_buf[..tx_len]),
        Err(DecodeError::InvalidTag { tag: 0xff }),
    );

    let mut funding_buf = [0; Funding::MAX_ENCODED_SIZE];
    let funding_len = funding().write_to(&mut funding_buf);
    let too_many = u64::try_from(MAX_PARTY_INPUTS + 1)
        .expect("the compile-time funding bound fits in u64")
        .to_be_bytes();
    funding_buf[2..10].copy_from_slice(&too_many);
    assert_eq!(
        Funding::decode_exact(&funding_buf[..funding_len]),
        Err(DecodeError::InvalidLength {
            got: MAX_PARTY_INPUTS + 1,
            max: MAX_PARTY_INPUTS,
        }),
    );

    let mut assertion_buf = [0; WebAuthnAssertion::MAX_ENCODED_SIZE];
    let assertion = webauthn_assertion();
    let assertion_len = assertion.write_to(&mut assertion_buf);
    let data_len_offset = 2 + 4 * assertion.r().len();
    let too_much_data = u64::try_from(MAX_WEBAUTHN_DATA_LENGTH + 1)
        .expect("the compile-time WebAuthn bound fits in u64")
        .to_be_bytes();
    assertion_buf[data_len_offset..data_len_offset + 8].copy_from_slice(&too_much_data);
    assert_eq!(
        WebAuthnAssertion::decode_exact(&assertion_buf[..assertion_len]),
        Err(DecodeError::InvalidLength {
            got: MAX_WEBAUTHN_DATA_LENGTH + 1,
            max: MAX_WEBAUTHN_DATA_LENGTH,
        }),
    );
}

/// The two proof variants the cutover removed, named one at a time.
///

#[test]
fn maximum_bounded_lists_reach_their_declared_codec_bounds() {
    let maker = List::all([CoinId::from_bytes([1; CoinId::LENGTH]); MAX_PARTY_INPUTS]);
    let taker = List::all([CoinId::from_bytes([2; CoinId::LENGTH]); MAX_PARTY_INPUTS]);
    let funding = Funding::new(maker, taker);
    assert_eq!(funding.encoded_size(), Funding::MAX_ENCODED_SIZE);

    let assertion = WebAuthnAssertion::new(
        [3; 32],
        [4; 32],
        [5; 32],
        [6; 32],
        List::all([7; MAX_WEBAUTHN_DATA_LENGTH]),
    );
    assert_eq!(
        assertion.encoded_size(),
        WebAuthnAssertion::MAX_ENCODED_SIZE,
    );
    let auth = Auth::webauthn(assertion);
    assert_eq!(auth.encoded_size(), Auth::MAX_ENCODED_SIZE);

    let scope = hellas_kernel::DepositScope {
        max_deposit: 2,
        max_award: 1,
        remainder: PayloadHash::default(),
        max_job_price: 1,
        expiry: BlockHeight::new(20),
    };
    let delegation = hellas_kernel::CoinDelegation::Scoped(key(1), scope);
    let parties = Parties::new(
        PartyKeys::new(key(2), key(3), delegation),
        PartyKeys::new(key(4), key(5), delegation),
    );
    let payouts = List::all([Payout::with_delegation(key(2), delegation, 3); MAX_EDGE_OUTPUTS]);
    let wide_terms = Terms::basic(
        ProtocolCode::new(7),
        parties,
        BlockHeight::new(8),
        payouts.clone(),
    );
    assert_eq!(wide_terms.encoded_size(), Terms::MAX_ENCODED_SIZE);
    let max_proof = Proof::Agreed {
        terms: wide_terms,
        contest: PayloadHash::default(),
        lanes: [0, 0],
        validity: hellas_kernel::Validity {
            from: 0,
            through: 1,
        },
        auth: [PartyAuth::owner(auth.clone()), PartyAuth::owner(auth)],
    };
    let tx = Tx::close(EdgeId::from_bytes([1; 32]), max_proof, payouts);
    assert_eq!(tx.encoded_size(), 5_994);
    assert_eq!(tx.encoded_size(), Tx::MAX_ENCODED_SIZE);
    assert_canonical_round_trip(&tx, &mut [0; Tx::MAX_ENCODED_SIZE + 1]);
}

#[test]
fn arbitrary_transaction_bytes_never_panic_the_decoder() {
    const CASES: usize = 4_096;

    let mut rng = XorShift64::new(0x6a09_e667_f3bc_c909);
    let mut buf = [0_u8; Tx::MAX_ENCODED_SIZE];

    for case in 0..CASES {
        let random = rng.next_u64().to_le_bytes();
        let sampled_length =
            usize::from(u16::from_le_bytes([random[0], random[1]])) % (Tx::MAX_ENCODED_SIZE + 1);
        let length = match case {
            0 => 0,
            1 => Tx::MAX_ENCODED_SIZE,
            _ => sampled_length,
        };
        rng.fill(&mut buf[..length]);

        if case % 4 == 0 && length >= 2 {
            buf[0] = 1;
            buf[1] = 13;
        }

        let result = Tx::decode(&buf[..length]);
        if let Ok((_, consumed)) = result {
            assert!(consumed <= length);
        }
    }
}

/// Exercises the maximum-width terms and funding witnesses.
#[test]
fn basic_terms_encoding_is_byte_identical() {
    const BASIC_BYTES: &str = "010b0007010331313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313100323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232000101000000000000006500000000000000020107313131313131313131313131313131313131313131313131313131313131313131000000000000000029010732323232323232323232323232323232323232323232323232323232323232323200000000000000003b";
    const BASIC_HASH: &str = "8544185735b8328460c568236772fdbf7397fdcc56f80a11818b231531105766";
    let basic = Terms::basic(
        ProtocolCode::new(7),
        Parties::new(PartyKeys::sole(key(0x31)), PartyKeys::sole(key(0x32))),
        BlockHeight::new(101),
        payouts(),
    );
    let mut buf = [0; Terms::MAX_ENCODED_SIZE];
    let written = basic.write_to(&mut buf);
    assert_hex(&buf[..written], BASIC_BYTES);
    assert_hex(&basic.hash().to_bytes(), BASIC_HASH);
    assert_eq!(Terms::decode_exact(&buf[..written]), Ok(basic));
}

fn assert_hex(bytes: &[u8], expected: &str) {
    assert_eq!(bytes.len() * 2, expected.len(), "golden length");
    for (index, byte) in bytes.iter().enumerate() {
        let Ok(value) = u8::from_str_radix(&expected[index * 2..index * 2 + 2], 16) else {
            panic!("golden byte {index} is not hex");
        };
        assert_eq!(*byte, value, "golden byte {index}");
    }
}

// Bilateral consent and lane wire encodings.

/// Stable tags identify the signer role, authority and signature kind.
#[test]
fn party_witness_role_and_curve_tags_are_pinned() {
    assert_eq!(Authority::Owner.tag(), 0);
    assert_eq!(Authority::Signer.tag(), 1);
    assert_eq!(Side::A.encoded_size(), 1);
    assert_eq!(Side::decode(&[0]), Ok((Side::A, 1)));
    assert_eq!(Side::decode(&[1]), Ok((Side::B, 1)));
    assert_eq!(Side::decode(&[2]), Err(DecodeError::InvalidTag { tag: 2 }));

    let sig = Sig::from_bytes([0x5a; Sig::LENGTH]);
    let mut buf = [0; PartyAuth::MAX_ENCODED_SIZE];

    // Envelope (format 1, tag 32), authority, then the `Auth` envelope
    // (tag 10) whose variant byte is the curve: 0 native secp256k1.
    let owner = PartyAuth::owner(sig);
    let written = owner.write_to(&mut buf);
    assert_hex(
        &buf[..written],
        concat!(
            "01200001",
            "0a00",
            "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
            "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
        ),
    );
    assert_eq!(PartyAuth::decode_exact(&buf[..written]), Ok(owner));

    let signer = PartyAuth::signer(sig);
    let written = signer.write_to(&mut buf);
    assert_eq!(&buf[..5], &[1, 32, 1, 1, 10]);
    assert_eq!(buf[5], 0, "native secp256k1 curve tag");
    assert_eq!(PartyAuth::decode_exact(&buf[..written]), Ok(signer));

    // 1 is the P-256 `WebAuthn` curve tag.
    let passkey = PartyAuth::owner(Auth::webauthn(WebAuthnAssertion::new(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        List::take([9; MAX_WEBAUTHN_DATA_LENGTH], 3),
    )));
    let written = passkey.write_to(&mut buf);
    assert_eq!(&buf[..6], &[1, 32, 0, 1, 10, 1]);
    assert_eq!(PartyAuth::decode_exact(&buf[..written]), Ok(passkey));

    // No third authority.
    buf[2] = 2;
    assert_eq!(
        PartyAuth::decode_exact(&buf[..written]),
        Err(DecodeError::InvalidTag { tag: 2 }),
    );
}

#[test]
fn coin_bytes_are_pinned_for_all_delegation_variants() {
    let mut buf = [0; Coin::MAX_ENCODED_SIZE];

    let owned = Coin::issue(key(0x31), None, 7);
    let written = owned.write_to(&mut buf);
    assert_eq!(written, 44);
    assert_hex(
        &buf[..written],
        "0104313131313131313131313131313131313131313131313131313131313131313131000000000000000007",
    );
    assert_eq!(Coin::decode_exact(&buf[..written]), Ok(owned));

    let delegated = Coin::issue(key(0x31), Some(key(0x41)), 7);
    let written = delegated.write_to(&mut buf);
    assert_eq!(written, 77);
    assert_hex(
        &buf[..written],
        "0104313131313131313131313131313131313131313131313131313131313131313131014141414141414141414141414141414141414141414141414141414141414141410000000000000007",
    );
    assert_eq!(Coin::decode_exact(&buf[..written]), Ok(delegated));

    let scoped = Coin::with_delegation(
        key(0x31),
        hellas_kernel::CoinDelegation::Scoped(
            key(0x41),
            hellas_kernel::DepositScope {
                max_deposit: 2,
                max_award: 1,
                remainder: PayloadHash::from_bytes([0; 32]),
                max_job_price: 17,
                expiry: BlockHeight::new(31),
            },
        ),
        7,
    );
    let written = scoped.write_to(&mut buf);
    assert_eq!(written, Coin::MAX_ENCODED_SIZE);
    assert_eq!(written, 143);
    assert_hex(
        &buf[..written],
        "01043131313131313131313131313131313131313131313131313131313131313131310241414141414141414141414141414141414141414141414141414141414141414100000000000000020000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000110101000000000000001f0000000000000007",
    );
    assert_eq!(Coin::decode_exact(&buf[..written]), Ok(scoped));

    buf[2 + Key::LENGTH] = 3;
    assert_eq!(
        Coin::decode_exact(&buf[..written]),
        Err(DecodeError::InvalidTag { tag: 3 }),
    );
}

/// Each party commits `owner ‖ signer ‖ payout_delegate`, maker first.
/// Every key here is distinct, so a layout that swapped two of them
/// moves a byte.
#[test]
fn party_keys_bytes_are_pinned() {
    let parties = Parties::new(
        PartyKeys::new(
            key(0x31),
            key(0x41),
            hellas_kernel::CoinDelegation::plain(Some(key(0x51))),
        ),
        PartyKeys::new(
            key(0x32),
            key(0x42),
            hellas_kernel::CoinDelegation::plain(None),
        ),
    );
    let mut buf = [0; Parties::MAX_ENCODED_SIZE];
    let written = parties.write_to(&mut buf);
    assert_eq!(written, 169);

    assert_hex(
        &buf[..written],
        concat!(
            "0103",
            "313131313131313131313131313131313131313131313131313131313131313131",
            "414141414141414141414141414141414141414141414141414141414141414141",
            "01515151515151515151515151515151515151515151515151515151515151515151",
            "323232323232323232323232323232323232323232323232323232323232323232",
            "424242424242424242424242424242424242424242424242424242424242424242",
            "00",
        ),
    );
    assert_eq!(Parties::decode_exact(&buf[..written]), Ok(parties));
    assert_eq!(parties.get(hellas_kernel::Side::A).owner(), key(0x31));
    assert_eq!(parties.get(hellas_kernel::Side::A).signer(), key(0x41));
    assert_eq!(
        parties
            .get(hellas_kernel::Side::A)
            .payout_delegation()
            .key(),
        Some(key(0x51))
    );
    assert_eq!(
        parties
            .get(hellas_kernel::Side::B)
            .payout_delegation()
            .key(),
        None
    );
}

const fn golden_reshape_inputs() -> List<CoinId, MAX_EDGE_INPUTS> {
    List::take(
        [
            CoinId::from_bytes([0x61; CoinId::LENGTH]),
            CoinId::from_bytes([0x62; CoinId::LENGTH]),
            CoinId::from_bytes([0; CoinId::LENGTH]),
            CoinId::from_bytes([0; CoinId::LENGTH]),
            CoinId::from_bytes([0; CoinId::LENGTH]),
            CoinId::from_bytes([0; CoinId::LENGTH]),
            CoinId::from_bytes([0; CoinId::LENGTH]),
            CoinId::from_bytes([0; CoinId::LENGTH]),
        ],
        2,
    )
}

fn golden_reshape_outputs() -> List<Payout, MAX_EDGE_OUTPUTS> {
    let mut outputs = [Payout::default(); MAX_EDGE_OUTPUTS];
    outputs[0] = Payout::delegated(key(0x31), Some(key(0x41)), 11);
    outputs[1] = Payout::new(key(0x71), 22);
    List::take(outputs, 2)
}

/// The owner transaction: tag 3, its inputs, its outputs, its owner's
/// `Auth`. And the two hashes that bind it — the payload the owner signs
/// and the ids of the coins it issues — which pin `OWNER_RESHAPE` and
/// `COIN_RESHAPE`.
#[test]
fn reshape_bytes_and_hashes_are_pinned() {
    let inputs = golden_reshape_inputs();
    let outputs = golden_reshape_outputs();
    let tx = Tx::Owner(Reshape::new(
        inputs.clone(),
        outputs.clone(),
        Auth::native(Sig::from_bytes([0x5a; Sig::LENGTH])),
    ));
    let mut buf = [0; Tx::MAX_ENCODED_SIZE];
    let written = tx.write_to(&mut buf);
    assert_eq!(tx.encoded_size(), written);
    let Tx::Owner(reshape) = &tx else {
        unreachable!()
    };
    let mut body = [0; Reshape::MAX_ENCODED_SIZE];
    assert_eq!(reshape.encoded_size(), reshape.write_to(&mut body));
    assert_hex(
        &buf[..written],
        concat!(
            // Tx envelope, owner variant 3.
            "010d03",
            // Two input ids.
            "0000000000000002",
            "6161616161616161616161616161616161616161616161616161616161616161",
            "6262626262626262626262626262626262626262626262626262626262626262",
            // Two payouts: delegated, then undelegated.
            "0000000000000002",
            "0107313131313131313131313131313131313131313131313131313131313131313131",
            "01414141414141414141414141414141414141414141414141414141414141414141",
            "000000000000000b",
            "0107717171717171717171717171717171717171717171717171717171717171717171",
            "00",
            "0000000000000016",
            // The owner's native `Auth`.
            "010a00",
            "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
            "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
        ),
    );
    assert_eq!(Tx::decode_exact(&buf[..written]), Ok(tx));

    assert_hex(
        &Reshape::payload_hash(NETWORK, &inputs, &outputs).to_bytes(),
        "59bdc47623d9a71282ae3e284506291d20a4f140c7bcc74ae2e942470f069e8a",
    );
    let ids = Reshape::output_ids(NETWORK, &inputs, &outputs);
    assert_eq!(ids.len(), 2);
    assert_hex(
        &ids.as_slice()[0].to_bytes(),
        "e04b82c053e104cd191bdd1b9d59beec7fbd37d1f6cc44ed549d8bad79d61b9e",
    );
    assert_hex(
        &ids.as_slice()[1].to_bytes(),
        "ad2e50c146e621002541ffb835ae3732715e0f4e7a806c1cfc6b4e3cd042111b",
    );

    // The payload is network-bound; the ids are too, so a reshape on one
    // network issues no coin another network could have named.
    let other = hellas_kernel::NetworkId::new("hellas-kernel-other").expect("legal id");
    assert_ne!(
        Reshape::payload_hash(other, &inputs, &outputs),
        Reshape::payload_hash(NETWORK, &inputs, &outputs),
    );
    assert_ne!(Reshape::output_ids(other, &inputs, &outputs), ids);
}

#[test]
fn channel_record_and_violation_wire_widths() {
    use hellas_kernel::{
        ChannelRecord, Side, SignedWorkResult, StartId, StartKind, WorkResultOutcome,
        WorkViolation, WorkViolationKind,
    };
    let record = ChannelRecord {
        edge: EdgeId::from_bytes([0x11; 32]),
        start_id: StartId::from_bytes([0x22; 32]),
        start_height: 5,
        kind: StartKind::By(Side::B),
        claim: 7,
        lanes: [11, 9],
        spoke: [true, true],
        slashed: [true, false],
        exit: [false, true],
    };
    let mut bytes = [0; 101];
    assert_eq!(record.write_to(&mut bytes), 101);
    assert_hex(
        &bytes,
        concat!(
            "012301",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222222222222222222222222222",
            "0000000000000005",
            "01",
            "0000000000000007",
            "000000000000000b",
            "0000000000000009",
            "27"
        ),
    );
    assert_eq!(ChannelRecord::decode_exact(&bytes), Ok(record));
    let channel = hellas_xet::XetHash::from_bytes([0x33; 32]);
    let authorization = support::work_authorization(channel, Side::B, 2, BlockHeight::new(3), 1);
    let work_id = authorization.work_id(NETWORK, channel);
    let result = |variant| SignedWorkResult {
        result: support::work_result(
            &authorization,
            work_id,
            variant,
            WorkResultOutcome::Finished,
        ),
        signature: Sig::from_bytes([0; 64]),
    };
    let mut evidence = WorkViolation {
        authorization,
        signatures: [Sig::from_bytes([0; 64]); 2],
        first: result(1),
        kind: WorkViolationKind::TermsViolation,
    };
    let mut wire = [0; 1123];
    assert_eq!(evidence.write_to(&mut wire), 792);
    assert_eq!(WorkViolation::decode_exact(&wire[..792]), Ok(evidence));
    evidence.kind = WorkViolationKind::Equivocation(result(2));
    assert_eq!(evidence.write_to(&mut wire), 1123);
    assert_eq!(WorkViolation::decode_exact(&wire), Ok(evidence));
}

fn vector_channel() -> hellas_kernel::ChannelTerms {
    use hellas_kernel::{
        ChannelTerms, CoinDelegation, PayoutDestination, Penalty, PenaltyRoute, SideTerms,
    };
    ChannelTerms {
        parties: Parties::new(PartyKeys::sole(key(1)), PartyKeys::sole(key(2))),
        horizon: BlockHeight::new(101),
        timing: hellas_kernel::ChannelTiming {
            evidence: 8,
            filing: 3,
            ..support::TIMING
        },
        side: [
            SideTerms {
                cap: 13,
                deposit: 7,
                penalty: Penalty {
                    understate: 2,
                    violation: 5,
                    miss: 3,
                },
                job_price_max: 3,
                route: PenaltyRoute {
                    award: 4,
                    remainder: Some(PayoutDestination {
                        owner: key(3),
                        delegation: CoinDelegation::Plain(key(4)),
                    }),
                },
            },
            SideTerms {
                cap: 11,
                ..SideTerms::default()
            },
        ],
        fee_payer: Side::B,
        private_policy_commitment: [0x55; 32],
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one table covers every signed channel preimage"
)]
fn channel_signing_vectors() {
    use hellas_kernel::{
        ChannelRecord, LaneCert, PayoutDestination, SignedWorkResult, StartId, StartKind, Validity,
        WorkResultOutcome, WorkViolation, WorkViolationKind, absent_lane_digest, agreed_digest,
        channel_id, concede_digest, consent_digest, contest_digest, exit_digest, respond_digest,
        start_digest, violation_cause,
    };
    let c = vector_channel();
    c.validate(BlockHeight::new(0))
        .expect("admissible vector terms");
    let th = Terms::channel(c).hash();
    let edge = EdgeId::from_bytes([0x17; 32]);
    let now = BlockHeight::new(9);
    let valid = Validity {
        from: 7,
        through: 12,
    };
    let cert = LaneCert {
        edge,
        terms_hash: th,
        payer: Side::B,
        cumulative: 3,
    };
    let start = start_digest(NETWORK, edge, th, Side::A, 2, Some(&cert), valid);
    let id = StartId::derive(NETWORK, edge, th, StartKind::By(Side::A), start, now);
    let record = ChannelRecord {
        edge,
        start_id: id,
        start_height: now.get(),
        kind: StartKind::By(Side::A),
        claim: 2,
        lanes: [2, 3],
        spoke: [true, false],
        slashed: [false, true],
        exit: [true, false],
    };
    let contest = contest_digest(NETWORK, edge, th, Some(&record), now, c.timing.response);
    let agreed = agreed_digest(NETWORK, edge, th, contest, [4, 5], valid);
    let channel = channel_id(NETWORK, edge, th);
    let authorization = support::work_authorization(channel, Side::B, 1, now, 1);
    let evidence = WorkViolation {
        authorization,
        signatures: [Sig::from_bytes([0x51; 64]); 2],
        first: SignedWorkResult {
            result: support::work_result(
                &authorization,
                authorization.work_id(NETWORK, channel),
                2,
                WorkResultOutcome::Finished,
            ),
            signature: Sig::from_bytes([0x61; 64]),
        },
        kind: WorkViolationKind::TermsViolation,
    };
    let mut wire = [0; hellas_kernel::ChannelTerms::MAX_ENCODED_SIZE];
    let n = c.write_to(&mut wire);
    assert_hex(
        &wire[..n],
        concat!(
            "0103010101010101010101010101010101010101010101010101010101010101",
            "0101010101010101010101010101010101010101010101010101010101010101",
            "0101010100020202020202020202020202020202020202020202020202020202",
            "0202020202020202020202020202020202020202020202020202020202020202",
            "0202020202020200010100000000000000650000000000000001000000000000",
            "0001000000000000000100000000000000010000000000000002000000000000",
            "00030000000000000008000000000000000d0000000000000007000000000000",
            "0002000000000000000500000000000000030000000000000003000000000000",
            "0004010303030303030303030303030303030303030303030303030303030303",
            "0303030301040404040404040404040404040404040404040404040404040404",
            "040404040404000000000000000b000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "5555555555555555555555555555555555555555555555555555555555555555",
        ),
    );
    for (bytes, expected) in [
        (
            th.to_bytes(),
            "a52d343ecd1d53d0fe4e762c1159d61e376761ebe693e1b6b073f10758da17ca",
        ),
        (
            channel.into_bytes(),
            "439e4eab87450e0787cfa00827e090b6de79da7cdb5cdd689f79f32e52062191",
        ),
        (
            consent_digest(NETWORK, agreed, Side::B, Authority::Signer).to_bytes(),
            "84f2cd4dcc1ce33424a2779598ac5c6402496e8514ea178eeef8e1977e474333",
        ),
        (
            cert.digest(NETWORK).to_bytes(),
            "d84c16c0c8f712055e4b429db5f9c93d3ed76bd6c28d99746092c1a6a7658a40",
        ),
        (
            absent_lane_digest(NETWORK, edge, th, Side::B).to_bytes(),
            "81d38004d8b723ca169a431657dab02b68de92369da6b27613297dc12f5f4d30",
        ),
        (
            start.to_bytes(),
            "afc68d160777bdcc4c74af8805c92e656d6b4e261d7670223d9eb0ca8e635910",
        ),
        (
            start_digest(NETWORK, edge, th, Side::A, 2, None, valid).to_bytes(),
            "60a37ae57c91adafef417be5a5b2752e226df271ff7d699d40a3c75de246120c",
        ),
        (
            id.to_bytes(),
            "7e123ca0be6edcd39fe6f95063f3eb23bfedbcb23625471bc9701957fa08d377",
        ),
        (
            respond_digest(NETWORK, edge, th, id, Side::A, &cert).to_bytes(),
            "38f5e72e211aa706d337992f46a3da0cfb8de21269e4c742e743a0af690e7276",
        ),
        (
            concede_digest(NETWORK, edge, th, id, Side::B).to_bytes(),
            "d7b1d385027968fc91434aa25f36e8c352960e7eef7b6971e3037c9ee7ea46d8",
        ),
        (
            exit_digest(NETWORK, edge, th, id, Side::B).to_bytes(),
            "fce5f707fb6e92a648fafd2515662082c6b46358cc6988d1a49e33f1a5f15515",
        ),
        (
            contest.to_bytes(),
            "610ec18ddbaa3ce38bc803498c274d163551f0a13a0763aa1ddbc8d3e6ae9344",
        ),
        (
            contest_digest(NETWORK, edge, th, None, now, c.timing.response).to_bytes(),
            "9175ba5f69c42cd4dd4edcbb49e532c5747b65fef962f5277ffbad3fd039af71",
        ),
        (
            agreed.to_bytes(),
            "eec6d87bfeaacefceca9e7afa7dfe679664da7c174b24f4b30902064176c9ddb",
        ),
        (
            violation_cause(NETWORK, edge, th, Side::B, &evidence).to_bytes(),
            "501bb1116452a63c8ed0a06eff3c9b4267790b82e45edaa5539db193955eb6d0",
        ),
        (
            PayoutDestination::commitment(c.side[0].route.remainder).to_bytes(),
            "297001ccaf7fff840b4ec05a24cc8e183067c557cf051d472d0eb982c16e78c5",
        ),
    ] {
        assert_hex(&bytes, expected);
    }
}

#[test]
fn simultaneous_penalties_exhaust_even_a_word_sized_deposit() {
    use hellas_kernel::{
        ChannelRecord, EdgeValues, Penalty, PenaltyRoute, SideTerms, StartKind, settle,
    };
    for (deposit, other_cap) in [(u64::MAX - 1, 0), (u64::MAX - 2, 1)] {
        let mut c = vector_channel();
        c.side = [
            SideTerms {
                cap: 1,
                deposit,
                penalty: Penalty {
                    violation: deposit,
                    understate: deposit,
                    miss: 0,
                },
                route: PenaltyRoute {
                    award: deposit,
                    remainder: None,
                },
                job_price_max: other_cap,
            },
            SideTerms {
                cap: other_cap,
                ..SideTerms::default()
            },
        ];
        if other_cap > 0 {
            c.validate(BlockHeight::new(0)).unwrap();
        }
        let record = ChannelRecord {
            edge: EdgeId::default(),
            start_id: hellas_kernel::StartId::default(),
            start_height: 1,
            kind: StartKind::By(Side::A),
            claim: 0,
            lanes: [1, 0],
            spoke: [true, true],
            slashed: [true, false],
            exit: [false, false],
        };
        let outputs = settle(
            &c,
            EdgeValues::new(u64::MAX, 0, Fees::ZERO),
            Some(&record),
            BlockHeight::new(2),
            record.lanes,
            None,
        )
        .unwrap();
        assert_eq!(outputs.as_slice(), &[Payout::new(key(2), u64::MAX)]);
    }
}
