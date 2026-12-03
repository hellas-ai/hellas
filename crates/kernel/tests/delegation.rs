//! Owner-authorized reshapes, Basic opens and Basic payout delegation.

#![allow(clippy::alloc_instead_of_core)]
#![allow(clippy::disallowed_types)]
#![allow(clippy::expect_used)]
#![allow(clippy::std_instead_of_alloc)]
#![allow(clippy::std_instead_of_core)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::indexing_slicing)] // tests may index; the panic-freedom lock targets src

mod support;

use hellas_kernel::{
    ApplyError, ApplyOutcome, Auth, Authority, BlockHash, BlockHeight, CloseKind, Coin, CoinId,
    Context, EdgeId, EventKind, Funding, Genesis, InvalidOpenReason, InvalidProofReason,
    InvalidReshapeReason, Key, List, MAX_EDGE_INPUTS, MAX_EDGE_OUTPUTS, MAX_PARTY_INPUTS, Parties,
    PartyKeys, Payout, Proof, ProtocolCode, Reshape, Sig, State, Terms, Tx,
};
use support::{
    FAKE_VERIFIER, NETWORK, coin_id, key,
    map_store::{MapStore, map_state},
};

const O: Key = key(0x10);
const N: Key = key(0x11);
const N2: Key = key(0x12);
const P: Key = key(0x20);
const PN: Key = key(0x21);
const K: Key = key(0x30);

const O_COIN: CoinId = coin_id(0x41);
const O_COIN_2: CoinId = coin_id(0x42);
const P_COIN: CoinId = coin_id(0x43);
const K_COIN: CoinId = coin_id(0x44);

const VALUE: u64 = 100;
const HORIZON: BlockHeight = BlockHeight::new(1_000);

const fn at(height: u64) -> Context {
    Context::new(
        NETWORK,
        BlockHeight::new(height),
        BlockHash::from_bytes([0; BlockHash::LENGTH]),
    )
}

fn genesis() -> State<MapStore> {
    map_state([
        Genesis::coin(O_COIN, O, VALUE),
        Genesis::coin(O_COIN_2, O, VALUE),
        Genesis::coin(P_COIN, P, VALUE),
        Genesis::coin(K_COIN, K, DUST),
    ])
}

/// Owner and delegated signatures follow the committed payout destination.
const DUST: u64 = 10;

fn apply(state: &mut State<MapStore>, context: Context, tx: &Tx) -> ApplyOutcome {
    match state.apply(context, &FAKE_VERIFIER, tx) {
        Ok(outcome) => outcome,
        Err(error) => panic!("expected {tx:?} to apply, got {error:?}"),
    }
}

/// Applies `tx`, requires the exact refusal, and requires that nothing
/// moved.
fn refuse(state: &mut State<MapStore>, context: Context, tx: &Tx, expected: ApplyError) {
    let coins: Vec<_> = state.store().coins().collect();
    let edges: Vec<_> = state.store().edges().collect();
    let chunks: Vec<_> = state.store().registry_chunks().collect();
    assert_eq!(state.apply(context, &FAKE_VERIFIER, tx), Err(expected));
    assert_eq!(state.store().coins().collect::<Vec<_>>(), coins);
    assert_eq!(state.store().edges().collect::<Vec<_>>(), edges);
    assert_eq!(state.store().registry_chunks().collect::<Vec<_>>(), chunks);
}

fn inputs(ids: &[CoinId]) -> List<CoinId, MAX_EDGE_INPUTS> {
    support::list(ids)
}

fn payouts(entries: &[Payout]) -> List<Payout, MAX_EDGE_OUTPUTS> {
    support::list(entries)
}

fn party_coins(ids: &[CoinId]) -> List<CoinId, MAX_PARTY_INPUTS> {
    support::list(ids)
}

/// A reshape of `inputs` into `outputs`, authorized by `signer`.
fn reshape(ids: &[CoinId], outputs: &[Payout], signer: Key) -> Tx {
    let inputs = inputs(ids);
    let outputs = payouts(outputs);
    let hash = Reshape::payload_hash(NETWORK, &inputs, &outputs);
    Tx::Owner(Reshape::new(
        inputs,
        outputs,
        Auth::native(Sig::placeholder(signer, hash)),
    ))
}

fn reshape_ids(ids: &[CoinId], outputs: &[Payout]) -> Vec<CoinId> {
    Reshape::output_ids(NETWORK, &inputs(ids), &payouts(outputs))
        .iter()
        .copied()
        .collect()
}

/// O reshapes one of its coins into a coin of the same value delegated
/// to `to`, and returns the new coin's id.
fn delegate(state: &mut State<MapStore>, coin: CoinId, to: Key) -> CoinId {
    let outputs = [Payout::delegated(O, Some(to), VALUE)];
    apply(state, at(1), &reshape(&[coin], &outputs, O));
    reshape_ids(&[coin], &outputs)[0]
}

use support::witness;

fn open(
    maker_coins: &[CoinId],
    taker_coins: &[CoinId],
    terms: &Terms,
    authorities: (Authority, Authority),
) -> Tx {
    let funding = Funding::new(party_coins(maker_coins), party_coins(taker_coins));
    let parties = terms.parties();
    support::open(
        funding,
        terms.clone(),
        (parties.get(hellas_kernel::Side::A), authorities.0),
        (parties.get(hellas_kernel::Side::B), authorities.1),
    )
}

fn edge_of(maker_coins: &[CoinId], taker_coins: &[CoinId], terms: &Terms) -> EdgeId {
    Tx::edge_id_of(
        &Funding::new(party_coins(maker_coins), party_coins(taker_coins)),
        terms,
    )
}

const fn invalid_open(output: EdgeId, reason: InvalidOpenReason) -> ApplyError {
    ApplyError::InvalidOpen { output, reason }
}

fn basic(maker: PartyKeys, taker: PartyKeys, outputs: &[Payout]) -> Terms {
    Terms::basic(
        ProtocolCode::new(5),
        Parties::new(maker, taker),
        HORIZON,
        payouts(outputs),
    )
}

/// O's party as run by node key N, its payouts back to N.
const O_VIA_N: PartyKeys = PartyKeys::new(O, N, hellas_kernel::CoinDelegation::plain(Some(N)));
/// reshape consumes its inputs, so its replay finds them gone.
#[test]
fn a_replayed_delegation_finds_its_input_consumed() {
    let mut state = genesis();
    let to_node = [Payout::delegated(O, Some(N), VALUE)];
    let delegation = reshape(&[O_COIN], &to_node, O);
    apply(&mut state, at(1), &delegation);
    let delegated = reshape_ids(&[O_COIN], &to_node)[0];
    assert_eq!(
        state.store().coin(delegated),
        Some(Coin::issue(O, Some(N), VALUE))
    );

    // O fires N: the delegated coin back to O, undelegated.
    let back = [Payout::new(O, VALUE)];
    let revocation = reshape(&[delegated], &back, O);
    apply(&mut state, at(2), &revocation);
    let swept = reshape_ids(&[delegated], &back)[0];
    assert_eq!(state.store().coin(swept), Some(Coin::issue(O, None, VALUE)));

    // The attacker resubmits the public bytes of both. Neither lands.
    refuse(
        &mut state,
        at(3),
        &delegation,
        ApplyError::MissingCoin { id: O_COIN },
    );
    refuse(
        &mut state,
        at(3),
        &revocation,
        ApplyError::MissingCoin { id: delegated },
    );
}

/// A reshape moves value only for the inputs' one owner, under that
/// owner's own authorization. A delegate cannot produce a coin.
#[test]
fn only_the_owner_reshapes_and_only_its_own_coins() {
    let mut state = genesis();
    let delegated = delegate(&mut state, O_COIN, N);

    // The delegate signs a reshape of a coin delegated to it: refused,
    // because a reshape is verified against the owner and nothing else.
    refuse(
        &mut state,
        at(2),
        &reshape(&[delegated], &[Payout::new(K, VALUE)], N),
        ApplyError::InvalidReshape {
            reason: InvalidReshapeReason::BadSignature,
        },
    );
    // A stranger signs for O's coin.
    refuse(
        &mut state,
        at(2),
        &reshape(&[O_COIN_2], &[Payout::new(P, VALUE)], P),
        ApplyError::InvalidReshape {
            reason: InvalidReshapeReason::BadSignature,
        },
    );
    // Two owners' coins in one reshape: no one key could authorize it.
    refuse(
        &mut state,
        at(2),
        &reshape(&[O_COIN_2, P_COIN], &[Payout::new(O, 2 * VALUE)], O),
        ApplyError::InvalidReshape {
            reason: InvalidReshapeReason::OwnerMismatch,
        },
    );
    // Value is conserved exactly, in both directions.
    for value in [VALUE - 1, VALUE + 1] {
        refuse(
            &mut state,
            at(2),
            &reshape(&[O_COIN_2], &[Payout::new(O, value)], O),
            ApplyError::InvalidReshape {
                reason: InvalidReshapeReason::ValueMismatch,
            },
        );
    }
    // Nothing consumed is nobody authorizing.
    refuse(
        &mut state,
        at(2),
        &reshape(&[], &[], O),
        ApplyError::InvalidReshape {
            reason: InvalidReshapeReason::NoInputs,
        },
    );
    refuse(
        &mut state,
        at(2),
        &reshape(&[O_COIN_2, O_COIN_2], &[Payout::new(O, 2 * VALUE)], O),
        ApplyError::DuplicateInput { id: O_COIN_2 },
    );
}

/// An output id is fresh or the reshape is refused: a hand-picked
/// genesis id that collides with one cannot be overwritten.
#[test]
fn a_reshape_never_overwrites_a_live_coin() {
    let outputs = [Payout::new(P, VALUE)];
    let collision = reshape_ids(&[O_COIN], &outputs)[0];
    let mut state = map_state([
        Genesis::coin(O_COIN, O, VALUE),
        Genesis::coin(collision, K, 1),
    ]);
    refuse(
        &mut state,
        at(1),
        &reshape(&[O_COIN], &outputs, O),
        ApplyError::OutputExists { id: collision },
    );
}

/// The owner may pay anyone, split and merge, and set any delegate: the
/// reshape issues exactly the coins its outputs name, under the ids its
/// derivation gives them, and announces both sides.
#[test]
fn a_reshape_issues_exactly_the_coins_it_names() {
    let mut state = genesis();
    let outputs = [
        Payout::new(P, 30),
        Payout::delegated(O, Some(N2), 120),
        Payout::new(O, 50),
    ];
    let outcome = apply(
        &mut state,
        at(1),
        &reshape(&[O_COIN, O_COIN_2], &outputs, O),
    );
    let ids = reshape_ids(&[O_COIN, O_COIN_2], &outputs);
    assert_eq!(
        outcome.public_event().map(|event| event.kind().clone()),
        Some(EventKind::CoinsReshaped {
            inputs: inputs(&[O_COIN, O_COIN_2]),
            outputs: support::list(&ids),
        }),
    );
    assert_eq!(state.store().coin(O_COIN), None);
    assert_eq!(state.store().coin(O_COIN_2), None);
    assert_eq!(state.store().coin(ids[0]), Some(Coin::issue(P, None, 30)));
    assert_eq!(
        state.store().coin(ids[1]),
        Some(Coin::issue(O, Some(N2), 120))
    );
    assert_eq!(state.store().coin(ids[2]), Some(Coin::issue(O, None, 50)));
}

// ── F1–F6: opens ──────────────────────────────────────────────────────

/// F3: a delegate may not open a basic edge. Its committed timeout pays
/// with no signature, so a delegate that could open one could park its
/// owner's coins until a height of its choosing with no exit for the
/// owner. Everything else about this open is legal: the coin is
/// delegated to the signer and the destination is the signer's.
#[test]
fn a_delegate_signed_basic_open_is_refused() {
    let mut state = genesis();
    let coin = delegate(&mut state, O_COIN, N);
    let terms = basic(O_VIA_N, PartyKeys::sole(K), &[O_VIA_N.payout(VALUE, false)]);
    let output = edge_of(&[coin], &[], &terms);
    refuse(
        &mut state,
        at(2),
        &open(&[coin], &[], &terms, (Authority::Signer, Authority::Owner)),
        invalid_open(output, InvalidOpenReason::BasicAuthNotOwner),
    );
    // The owner itself may open it, delegated coin and all.
    apply(
        &mut state,
        at(2),
        &open(&[coin], &[], &terms, (Authority::Owner, Authority::Owner)),
    );
}

/// F2: a delegate reaches the coins delegated to it and no others of
/// the same owner — not O's undelegated coins, and not O's coins
#[test]
fn a_timeout_payout_must_land_at_a_committed_destination() {
    let mut state = genesis();
    let taker = PartyKeys::sole(P);
    for outputs in [
        [Payout::new(K, VALUE)],
        [Payout::delegated(O, Some(N2), VALUE)],
        [Payout::new(O, VALUE)],
    ] {
        let terms = basic(O_VIA_N, taker, &outputs);
        let output = edge_of(&[O_COIN], &[], &terms);
        refuse(
            &mut state,
            at(1),
            &open(&[O_COIN], &[], &terms, (Authority::Owner, Authority::Owner)),
            invalid_open(output, InvalidOpenReason::TimeoutPayoutNotCommitted),
        );
    }
    // Both destinations, any split, a zero payout included.
    let terms = basic(
        O_VIA_N,
        taker,
        &[
            O_VIA_N.payout(60, false),
            taker.payout(40, false),
            taker.payout(0, false),
        ],
    );
    apply(
        &mut state,
        at(1),
        &open(&[O_COIN], &[], &terms, (Authority::Owner, Authority::Owner)),
    );
}

#[test]
fn a_mutual_close_pays_only_committed_destinations() {
    let taker = PartyKeys::sole(P);
    let terms = basic(O_VIA_N, taker, &[O_VIA_N.payout(VALUE, false)]);
    let mut state = genesis();
    apply(
        &mut state,
        at(1),
        &open(&[O_COIN], &[], &terms, (Authority::Owner, Authority::Owner)),
    );
    let edge = edge_of(&[O_COIN], &[], &terms);
    let close = |outputs: &[Payout], authorities: (Authority, Authority)| {
        let outputs = payouts(outputs);
        let hash = Tx::payload_hash(NETWORK, edge, CloseKind::Mutual, terms.hash(), &outputs);
        Tx::close(
            edge,
            Proof::mutual(
                witness(O_VIA_N, authorities.0, hash),
                witness(taker, authorities.1, hash),
            ),
            outputs,
        )
    };
    let signers = (Authority::Signer, Authority::Signer);
    for outputs in [
        [Payout::new(K, 50), taker.payout(50, false)],
        [Payout::delegated(O, Some(N2), 50), taker.payout(50, false)],
        [Payout::delegated(P, Some(N), 50), O_VIA_N.payout(50, false)],
    ] {
        refuse(
            &mut state,
            at(2),
            &close(&outputs, signers),
            ApplyError::InvalidProof {
                input: edge,
                reason: InvalidProofReason::PayoutNotCommitted,
            },
        );
    }
    let outputs = [O_VIA_N.payout(70, false), taker.payout(30, false)];
    apply(&mut state, at(2), &close(&outputs, signers));
    let ids = Tx::close_output_ids(edge, &payouts(&outputs));
    assert_eq!(
        state.store().coin(ids.as_slice()[0]),
        Some(Coin::issue(O, Some(N), 70))
    );
}

/// C3′: when an owner signs a close, its own payout is issued
/// undelegated; the signer counterparty keeps its delegation. The committed delegate is
/// then refused, and the signer-only close still pays it.
#[test]
fn an_owner_signed_mutual_close_pays_undelegated() {
    let taker = PartyKeys::new(P, PN, hellas_kernel::CoinDelegation::plain(Some(PN)));
    let terms = basic(O_VIA_N, taker, &[O_VIA_N.payout(VALUE, false)]);
    let mut state = genesis();
    apply(
        &mut state,
        at(1),
        &open(&[O_COIN], &[], &terms, (Authority::Owner, Authority::Owner)),
    );
    let edge = edge_of(&[O_COIN], &[], &terms);
    let close = |outputs: &[Payout], authorities: (Authority, Authority)| {
        let outputs = payouts(outputs);
        let hash = Tx::payload_hash(NETWORK, edge, CloseKind::Mutual, terms.hash(), &outputs);
        Tx::close(
            edge,
            Proof::mutual(
                witness(O_VIA_N, authorities.0, hash),
                witness(taker, authorities.1, hash),
            ),
            outputs,
        )
    };
    let owner = (Authority::Owner, Authority::Signer);
    let committed = [O_VIA_N.payout(60, false), taker.payout(40, false)];
    refuse(
        &mut state,
        at(2),
        &close(&committed, owner),
        ApplyError::InvalidProof {
            input: edge,
            reason: InvalidProofReason::PayoutNotCommitted,
        },
    );
    let stripped = [O_VIA_N.payout(60, true), taker.payout(40, false)];
    assert_eq!(stripped[0], Payout::new(O, 60));
    assert_eq!(stripped[1], Payout::delegated(P, Some(PN), 40));
    apply(&mut state, at(2), &close(&stripped, owner));
    let ids = Tx::close_output_ids(edge, &payouts(&stripped));
    assert_eq!(
        state.store().coin(ids.as_slice()[0]),
        Some(Coin::issue(O, None, 60))
    );
    assert_eq!(
        state.store().coin(ids.as_slice()[1]),
        Some(Coin::issue(P, Some(PN), 40))
    );
}

/// C3′ on the contest: an owner that starts a contest is leaving the
#[test]
fn reshape_rejects_zero_outputs_and_delegating_a_transfer() {
    for (outputs, reason) in [
        (
            vec![Payout::new(O, VALUE), Payout::new(O, 0)],
            InvalidReshapeReason::ZeroOutput,
        ),
        (
            vec![Payout::delegated(P, Some(N), VALUE)],
            InvalidReshapeReason::ForeignDelegation,
        ),
    ] {
        let mut state = genesis();
        refuse(
            &mut state,
            at(1),
            &reshape(&[O_COIN], &outputs, O),
            ApplyError::InvalidReshape { reason },
        );
    }
    let mut state = genesis();
    apply(
        &mut state,
        at(1),
        &reshape(&[O_COIN], &[Payout::new(P, VALUE)], O),
    );
}
