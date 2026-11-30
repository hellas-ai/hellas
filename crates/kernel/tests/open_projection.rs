//! What [`open_projection`] says an open will do, against what the open
//! path actually does.
//!
//! Two halves, and both are needed.
//!
//! The **differential** half opens real transactions against a real
//! store and requires the projection to have named, in advance, the
//! exact edge id, the exact locked value, reserve and committed
//! close-fee schedule, the exact timeout payout the terms had to commit,
//! and the exact rejection for every input the chain refuses. That is
//! what catches a projection whose plumbing reaches for the wrong
//! funding count, the wrong cost function, or the wrong half of a party
//! split.
//!
//! The **vector** half pins the same quantities to numbers computed by
//! hand from the fee schedule, and it is not redundant. Projection and
//! consensus deliberately share one implementation of every formula
//! here, so a change to a shared formula moves both answers together and
//! no differential could see it. The vectors are the independent
//! restatement: perturb the open cost, the reserve cost, the lifetime
//! rent, the timeout close price, or the value subtraction, and exactly
//! these assertions fail.
//!
//! Every schedule but one is nonzero. The deployed chain compiles
//! `KERNEL_FEES = Fees::ZERO`, and a suite that exercised only that
//! would pass against an implementation that had quietly dropped a term.
//!
//! On the development filesystem this repo lives on, `cargo` has been
//! seen to reuse a stale prebuilt binary and report failures the current
//! source does not produce; if these fail inexplicably, `touch` a source
//! file and confirm the run says "Compiling" before believing it.

#![allow(clippy::alloc_instead_of_core)]
#![allow(clippy::disallowed_types)]
#![allow(clippy::std_instead_of_alloc)]
#![allow(clippy::std_instead_of_core)]
#![allow(clippy::indexing_slicing)] // tests may index; the panic-freedom lock targets src

mod support;

use hellas_kernel::{
    ApplyError, ApplyOutcome, BlockHash, BlockHeight, CoinId, Context, EdgeId, EventKind, Fees,
    Genesis, InvalidOpenReason, Key, List, MAX_EDGE_OUTPUTS, MAX_PARTY_INPUTS, OpenFunding,
    OpenProjection, Parties, PartyKeys, Payout, ProtocolCode, State, Terms, Tx, open_projection,
};
use support::{FAKE_VERIFIER, FixedStore, NETWORK, coin_id, key, open, state};

const CLIENT: Key = key(7);
const PROVIDER: Key = key(8);
const PROTOCOL: ProtocolCode = ProtocolCode::new(1);

/// Funding owned by whichever party the case's terms name as maker, one
/// id per slot the widest case uses.
const MAKER_COINS: [CoinId; 3] = [coin_id(0x11), coin_id(0x12), coin_id(0x13)];
/// Funding owned by the case's taker.
const TAKER_COINS: [CoinId; 2] = [coin_id(0x21), coin_id(0x22)];

/// The fee schedules every shape is opened under.
///
/// `ZERO` because it is what the chain deploys; the rest because it is
/// not what the chain may assume. `(2, 5, 7, 11)` prices all four
/// dimensions distinctly, so a formula that swapped two of them cannot
/// coincide with the right answer; the last two isolate a single
/// dimension each.
const SCHEDULES: [Fees; 5] = [
    Fees::ZERO,
    Fees::new(1, 3, 0, 3),
    Fees::new(2, 5, 7, 11),
    Fees::new(0, 0, 0, 4),
    Fees::new(9, 0, 0, 0),
];

const HEIGHT: BlockHeight = BlockHeight::new(1);
const HORIZON: BlockHeight = BlockHeight::new(6);

/// Funding fanouts across the two party lists, all summing to the same
/// total so the fanout is the only thing that moves.
const FANOUTS: [(&[u64], &[u64]); 5] = [
    (&[900], &[]),
    (&[], &[900]),
    (&[400, 500], &[]),
    (&[400], &[500]),
    (&[100, 200, 300], &[150, 150]),
];

type CaseStore = FixedStore<5, 1>;

// ── The differential ──────────────────────────────────────────────────

/// Basic terms, every funding fanout the party lists admit, every
/// payout fanout, every schedule.
#[test]
fn projection_matches_apply_for_basic_opens() {
    for fees in SCHEDULES {
        for (maker, taker) in FANOUTS {
            for payouts in 1..=MAX_EDGE_OUTPUTS {
                let terms = basic_terms(fees, &funding_of(maker, taker), payouts);
                assert_projection_matches_apply(fees, maker, taker, &terms);
            }
        }
    }
}

/// The projection determines the exact amount a Basic timeout must pay.
#[test]
fn projection_names_the_exact_timeout_payout_apply_requires() {
    for fees in SCHEDULES {
        for payouts in 1..=MAX_EDGE_OUTPUTS {
            let maker = &[900];
            let funding = funding_of(maker, &[]);
            let terms = basic_terms(fees, &funding, payouts);
            let projection = project(fees, &funding, &terms);
            let Some(required) = projection.timeout_payout() else {
                panic!("basic terms commit a timeout payout");
            };
            assert_eq!(committed_payout(&terms), required);

            for wrong in [required - 1, required + 1] {
                let terms = Terms::basic(
                    PROTOCOL,
                    parties(),
                    HORIZON,
                    payouts_summing_to(wrong, payouts, CLIENT),
                );
                let mut state = case_state(
                    &terms,
                    Tx::edge_id_of(&funding.funding(), &terms),
                    maker,
                    &[],
                );
                assert_eq!(
                    reject(&mut state, fees, &funding, &terms),
                    InvalidOpenReason::TermsValueMismatch,
                );
            }
        }
    }
}

/// Every rejection the projection claims to reproduce, reproduced.
///
/// Each case moves exactly one thing: a funding total one unit below
/// what the debits come to, a sum that wraps, a horizon that is not in
/// the future, and one overflow per fee dimension. The projection's
/// error and the chain's must be the same value, not merely both errors.
#[test]
fn projection_returns_the_rejection_apply_returns() {
    let cases: [(&str, Fees, BlockHeight, &[u64], InvalidOpenReason); 6] = [
        (
            "funding one unit short",
            BOUNDARY_FEES,
            HORIZON,
            &[EXACT_DEBITS - 1],
            InvalidOpenReason::FundingInsufficient,
        ),
        (
            "funding sum wraps u64",
            Fees::ZERO,
            HORIZON,
            &[u64::MAX, u64::MAX],
            InvalidOpenReason::FundingOverflow,
        ),
        (
            "horizon is the open block",
            BOUNDARY_FEES,
            HEIGHT,
            &[900],
            InvalidOpenReason::TimeoutNotFuture,
        ),
        (
            "open fee wraps",
            Fees::new(u64::MAX, u64::MAX, 0, 0),
            HORIZON,
            &[900],
            InvalidOpenReason::FeeOverflow,
        ),
        (
            // A one-coin basic open touches two slots and reserves
            // five, so a slot price that wraps the reserve leaves the
            // open fee finite. Nothing else separates these two
            // overflows: both charge the same two proof units.
            "reserve wraps",
            Fees::new(0, u64::MAX / 4, 0, 0),
            HORIZON,
            &[900],
            InvalidOpenReason::ReserveOverflow,
        ),
        (
            "lifetime rent wraps",
            Fees::new(0, 0, 0, u64::MAX),
            HORIZON,
            &[900],
            InvalidOpenReason::LifetimeFeeOverflow,
        ),
    ];

    for (name, fees, horizon, maker, reason) in cases {
        let funding = funding_of(maker, &[]);
        let terms = Terms::basic(
            PROTOCOL,
            parties(),
            horizon,
            payouts_summing_to(0, 1, CLIENT),
        );
        assert_eq!(
            open_projection(HEIGHT, fees, &funding, &terms),
            Err(reason),
            "{name}: projection",
        );
        let mut state = case_state(
            &terms,
            Tx::edge_id_of(&funding.funding(), &terms),
            maker,
            &[],
        );
        assert_eq!(
            reject(&mut state, fees, &funding, &terms),
            reason,
            "{name}: apply",
        );
    }
}

/// Funding exactly equal to the debits opens a zero-value edge; one unit
/// less does not open at all. Both answers come from the projection
/// before either is submitted.
#[test]
fn projection_matches_apply_at_the_funding_boundary() {
    let funding = funding_of(&[EXACT_DEBITS], &[]);
    let terms = basic_terms(BOUNDARY_FEES, &funding, 1);
    let projection = project(BOUNDARY_FEES, &funding, &terms);
    assert_eq!(projection.values().value(), 0);
    assert_projection_matches_apply(BOUNDARY_FEES, &[EXACT_DEBITS], &[], &terms);
}

/// The open fee, lifetime rent, reserve, principal and timeout payout of
/// a Basic open, every number computed here from the schedule rather
/// than read back from the kernel.
///
/// This is the half a shared implementation cannot check against itself.
#[test]
fn projected_numbers_match_independently_computed_vectors() {
    // Basic, two coins totalling 114, opened at height 1 with a horizon
    // of 4. Open cost {base 1, slots 2+1, proofs 2} at (2,5,7,11):
    // 2 + 15 + 14 = 31. Rent: 11 a block for 3 blocks = 33. Reserve
    // cost {1, 5, 2}: 2 + 25 + 14 = 41. Principal: 114 - 31 - 33 - 41
    // = 9. A two-payout timeout costs {1, 2+1, 1} = 2 + 15 + 7 = 24, so
    // it distributes 9 + (41 - 24) = 26.
    let funding = funding_of(&[44, 70], &[]);
    let terms = Terms::basic(
        PROTOCOL,
        parties(),
        BlockHeight::new(4),
        payouts_summing_to(26, 2, CLIENT),
    );
    let projection = project(Fees::new(2, 5, 7, 11), &funding, &terms);
    assert_eq!(projection.open_fee(), 31);
    assert_eq!(projection.lifetime_fee(), 33);
    assert_eq!(projection.values().reserve(), 41);
    assert_eq!(projection.values().value(), 9);
    assert_eq!(projection.timeout_payout(), Some(26));
}

#[test]
fn projected_edge_id_is_the_derived_edge_id() {
    let fees = Fees::new(2, 5, 7, 11);
    let funding = funding_of(&[400, 500], &[]);
    let terms = basic_terms(fees, &funding, 1);
    let projection = project(fees, &funding, &terms);
    assert_eq!(
        projection.edge(),
        Tx::edge_id_of(&funding.funding(), &terms)
    );

    let swapped = OpenFunding::new(
        priced(&[MAKER_COINS[1], MAKER_COINS[0]], &[500, 400]),
        priced(&[], &[]),
    );
    assert_ne!(project(fees, &swapped, &terms).edge(), projection.edge());
}

// ── Harness ───────────────────────────────────────────────────────────

/// The schedule the funding-boundary cases are priced under.
const BOUNDARY_FEES: Fees = Fees::new(1, 3, 0, 3);

/// Exactly the three debits of a one-coin, one-payout basic open at
/// [`BOUNDARY_FEES`] over the five blocks to [`HORIZON`]: open
/// 1 + 3*2 = 7, rent 3*5 = 15, reserve 1 + 3*5 = 16.
const EXACT_DEBITS: u64 = 7 + 15 + 16;

const fn parties() -> Parties {
    Parties::new(PartyKeys::sole(CLIENT), PartyKeys::sole(PROVIDER))
}

const fn context(fees: Fees) -> Context {
    Context::with_fees(
        NETWORK,
        HEIGHT,
        BlockHash::from_bytes([0; BlockHash::LENGTH]),
        fees,
    )
}

fn total(maker: &[u64], taker: &[u64]) -> u64 {
    maker.iter().chain(taker).sum()
}

fn funding_of(maker: &[u64], taker: &[u64]) -> OpenFunding {
    OpenFunding::new(priced(&MAKER_COINS, maker), priced(&TAKER_COINS, taker))
}

fn priced(ids: &[CoinId], values: &[u64]) -> List<(CoinId, u64), MAX_PARTY_INPUTS> {
    let mut buf = [(CoinId::from_bytes([0; CoinId::LENGTH]), 0); MAX_PARTY_INPUTS];
    for (slot, (id, value)) in buf.iter_mut().zip(ids.iter().zip(values)) {
        *slot = (*id, *value);
    }
    let Some(coins) = List::new(buf, values.len()) else {
        panic!("case funds more coins than one party may");
    };
    coins
}

/// Basic terms whose committed timeout payouts sum to exactly what an
/// edge funded this way requires.
///
/// The two-pass construction the projection exists to make possible: a
/// draft fixes the horizon, the profile and the payout fanout — the only
/// three things the requirement depends on — and the second pass writes
/// payouts satisfying the number the first pass returned.
fn basic_terms(fees: Fees, funding: &OpenFunding, payouts: usize) -> Terms {
    let body = |outputs| Terms::basic(PROTOCOL, parties(), HORIZON, outputs);
    let draft = body(payouts_summing_to(0, payouts, CLIENT));
    let required = required_payout(fees, funding, &draft);
    body(payouts_summing_to(required, payouts, CLIENT))
}

/// The timeout amount for the provisional terms.
fn required_payout(fees: Fees, funding: &OpenFunding, draft: &Terms) -> u64 {
    let Some(required) = project(fees, funding, draft).timeout_payout() else {
        panic!("this shape commits a timeout payout");
    };
    required
}

/// `total` on the first payout and nothing on the rest. The kernel pins
/// the sum, so the split is free; the fanout is not, because it prices
/// the timeout close.
fn payouts_summing_to(total: u64, fanout: usize, owner: Key) -> List<Payout, MAX_EDGE_OUTPUTS> {
    let mut buf = [Payout::new(owner, 0); MAX_EDGE_OUTPUTS];
    buf[0] = Payout::new(owner, total);
    let Some(outputs) = List::new(buf, fanout) else {
        panic!("case commits more payouts than an edge may");
    };
    outputs
}

fn committed_payout(terms: &Terms) -> u64 {
    let Some(outputs) = terms.timeout_outputs() else {
        panic!("this shape commits a timeout payout");
    };
    outputs.iter().map(|payout| payout.value()).sum()
}

fn project(fees: Fees, funding: &OpenFunding, terms: &Terms) -> OpenProjection {
    match open_projection(HEIGHT, fees, funding, terms) {
        Ok(projection) => projection,
        Err(reason) => panic!("the case projects: {reason:?}"),
    }
}

/// The store has a slot for each funding input and the resulting edge.
fn case_state(terms: &Terms, edge: EdgeId, maker: &[u64], taker: &[u64]) -> State<CaseStore> {
    let store = FixedStore::empty(
        [
            MAKER_COINS[0],
            MAKER_COINS[1],
            MAKER_COINS[2],
            TAKER_COINS[0],
            TAKER_COINS[1],
        ],
        [edge],
    );
    let parties = terms.parties();
    state(
        store,
        [
            Genesis::coin(
                MAKER_COINS[0],
                parties.get(hellas_kernel::Side::A).owner(),
                at(maker, 0),
            ),
            Genesis::coin(
                MAKER_COINS[1],
                parties.get(hellas_kernel::Side::A).owner(),
                at(maker, 1),
            ),
            Genesis::coin(
                MAKER_COINS[2],
                parties.get(hellas_kernel::Side::A).owner(),
                at(maker, 2),
            ),
            Genesis::coin(
                TAKER_COINS[0],
                parties.get(hellas_kernel::Side::B).owner(),
                at(taker, 0),
            ),
            Genesis::coin(
                TAKER_COINS[1],
                parties.get(hellas_kernel::Side::B).owner(),
                at(taker, 1),
            ),
        ],
    )
}

fn at(values: &[u64], index: usize) -> u64 {
    values.get(index).copied().unwrap_or_default()
}

/// The transaction a case submits, authorized by whichever keys its own
/// terms name.
fn signed(funding: &OpenFunding, terms: &Terms) -> Tx {
    let parties = terms.parties();
    open(
        funding.funding(),
        terms.clone(),
        (
            hellas_kernel::PartyKeys::sole(parties.get(hellas_kernel::Side::A).owner()),
            hellas_kernel::Authority::Owner,
        ),
        (
            hellas_kernel::PartyKeys::sole(parties.get(hellas_kernel::Side::B).owner()),
            hellas_kernel::Authority::Owner,
        ),
    )
}

fn apply_open(
    state: &mut State<CaseStore>,
    fees: Fees,
    funding: &OpenFunding,
    terms: &Terms,
) -> ApplyOutcome {
    match state.apply(context(fees), &FAKE_VERIFIER, &signed(funding, terms)) {
        Ok(outcome) => outcome,
        Err(error) => panic!("the projected open was rejected: {error:?}"),
    }
}

fn reject(
    state: &mut State<CaseStore>,
    fees: Fees,
    funding: &OpenFunding,
    terms: &Terms,
) -> InvalidOpenReason {
    match state.apply(context(fees), &FAKE_VERIFIER, &signed(funding, terms)) {
        Err(ApplyError::InvalidOpen { reason, .. }) => reason,
        other => panic!("expected an invalid open, got {other:?}"),
    }
}

/// The whole differential for one case: project it, apply it, and
/// require the chain to have produced exactly what was projected.
fn assert_projection_matches_apply(fees: Fees, maker: &[u64], taker: &[u64], terms: &Terms) {
    let funding = funding_of(maker, taker);
    let projection = project(fees, &funding, terms);
    let mut state = case_state(terms, projection.edge(), maker, taker);
    let outcome = apply_open(&mut state, fees, &funding, terms);

    assert_edge_matches(&state, &outcome, &projection);
    assert_debits_account_for(&projection, total(maker, taker));
    if let Some(required) = projection.timeout_payout() {
        assert_eq!(
            committed_payout(terms),
            required,
            "the terms committed the projected requirement",
        );
    }
}

/// The edge the chain opened is the edge that was projected: same id,
/// same principal, same reserve, same committed close-fee schedule.
fn assert_edge_matches(
    state: &State<CaseStore>,
    outcome: &ApplyOutcome,
    projection: &OpenProjection,
) {
    let Some(event) = outcome.public_event() else {
        panic!("an open announces the edge it produced");
    };
    let EventKind::EdgeOpened { output, .. } = event.kind() else {
        panic!("an open announces an open");
    };
    assert_eq!(*output, projection.edge(), "derived edge id");
    let Some(edge) = state.store().edge(projection.edge()) else {
        panic!("the projected edge is live");
    };
    assert_eq!(
        edge.values(),
        projection.values(),
        "principal, reserve, close-fee schedule",
    );
}

/// The three debits are the whole difference between what was funded and
/// what the edge locked. Nothing is charged that the projection did not
/// name, and nothing it named goes uncharged.
fn assert_debits_account_for(projection: &OpenProjection, funded: u64) {
    let values = projection.values();
    assert_eq!(
        funded,
        projection.open_fee() + projection.lifetime_fee() + values.reserve() + values.value(),
    );
}
