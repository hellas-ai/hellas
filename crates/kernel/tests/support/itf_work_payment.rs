#![allow(clippy::redundant_pub_crate)]

//! Concrete payment and stake replay for the deterministic Quint traces.

use std::collections::{BTreeMap, BTreeSet};

use hellas_kernel::{
    ApplyError, ApplyOutcome, Authority, BlockHash, BlockHeight, CoinId, Context,
    EarnedCertificate, EdgeId, EventKind, Fees, Funding, Genesis, Key, List, MAX_EDGE_OUTPUTS,
    Move, Parties, Party, PartyAuth, PartyKeys, PaymentCloseResponse, PaymentCloseStart, Payout,
    PendingPaymentClose, PendingSlot, Proof, RegistryChunkId, StartId, State as KernelState, Terms,
    Tx, WorkPaymentStake, WorkPaymentTerms, WorkPaymentTiming, WorkStakeBondTerms, bond_lease_slot,
    freeze_digest, no_earned_digest, parse_bond_lease, parse_pending_close,
    pending_payment_close_slot, response_digest, start_digest, start_id,
};
use hellas_kernel::{
    Auth, BufferWriter, Decode, DecodeError, Encode, InvalidMoveReason, InvalidOpenReason,
    InvalidProofReason, LeaseScope, Reshape, ResponseWindow, Sig,
};
use itf::de::{As, Integer, Same};
use serde::Deserialize;

use crate::support::{
    FAKE_VERIFIER, NETWORK, coin_id, key, list,
    map_store::{MapStore, map_state},
    open, payouts, witness,
};

const CLIENT: Key = key(1);
const PROVIDER: Key = key(2);
const OTHER: Key = key(3);
const OPERATOR: Key = key(4);
const FOREIGN_NETWORK: hellas_kernel::NetworkId =
    match hellas_kernel::NetworkId::new("foreign-payment-trace") {
        Some(network) => network,
        None => panic!("literal is a legal network id"),
    };
const STAKE_COIN: CoinId = coin_id(3);
const PAYMENT_PARTIES: Parties = Parties::new(PartyKeys::sole(CLIENT), PartyKeys::sole(PROVIDER));
const BOND_PARTIES: Parties = Parties::new(PartyKeys::sole(PROVIDER), PartyKeys::sole(CLIENT));

// One model unit is two kernel units. Pricing payment proofs charges one
// more model unit for Freeze than for Adjudicated. The payment budget
// includes the common adjudication fee, which the model abstracts away.
// Flat pricing makes both stake dispositions cost one model unit.
const UNIT: u64 = 2;
const FUNDING: u64 = 5 * UNIT;
const STAKE: u64 = 5 * UNIT;
const OMISSION: u64 = 2 * UNIT;
const PAYMENT_BUDGET: u64 = FUNDING + UNIT;
const PAYMENT_SEED: u64 = PAYMENT_BUDGET + 2 * UNIT;
const PAYMENT_FEES: Fees = Fees::new(0, 0, UNIT, 0);
const BOND_FEES: Fees = Fees::new(UNIT, 0, 0, 0);

type CoinView = (Key, u64, Option<Key>, Option<LeaseScope>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Life {
    Unopened,
    Live,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum BondLife {
    BondUnopened,
    BondLive,
    Slashed,
    Recovered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Role {
    Client,
    Provider,
    Stranger,
}

impl Role {
    const fn party(self) -> Party {
        match self {
            Self::Client => Party::Maker,
            Self::Provider | Self::Stranger => Party::Taker,
        }
    }

    const fn key(self) -> Key {
        match self {
            Self::Client => CLIENT,
            Self::Provider => PROVIDER,
            Self::Stranger => OTHER,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Sink {
    ClientSink,
    ProviderSink,
    OtherSink,
}

impl Sink {
    const fn key(self) -> Key {
        match self {
            Self::ClientSink => CLIENT,
            Self::ProviderSink => PROVIDER,
            Self::OtherSink => OTHER,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum ResultTag {
    Finished,
    OtherFinish,
    Failed,
    Nonconforming,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum ProofKind {
    Equivocation,
    TermsViolation,
    ReservedCatena,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedResult {
    #[serde(with = "As::<Integer>")]
    channel: u8,
    #[serde(with = "As::<Integer>")]
    work_id: u64,
    body: ResultTag,
}

#[derive(Debug, Clone, Copy, Deserialize)]
struct Witness {
    #[serde(with = "As::<Integer>")]
    channel: u8,
    #[serde(rename = "workId", with = "As::<Integer>")]
    work_id: u64,
    kind: ProofKind,
    first: SignedResult,
    second: SignedResult,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Route {
    #[serde(with = "As::<Integer>")]
    client_award: u64,
    award_to: Sink,
    #[serde(with = "As::<Integer>")]
    remainder: u64,
    remainder_to: Sink,
}

impl Route {
    fn payouts(self) -> List<Payout, MAX_EDGE_OUTPUTS> {
        payouts(&[
            (self.award_to.key(), self.client_award * UNIT),
            (self.remainder_to.key(), self.remainder * UNIT),
        ])
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Margins {
    #[serde(with = "As::<Integer>")]
    admission: u64,
    #[serde(with = "As::<Integer>")]
    dispatch: u64,
    #[serde(with = "As::<Integer>")]
    delivery: u64,
    #[serde(with = "As::<Integer>")]
    oracle_grace: u64,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModelTerms {
    #[serde(with = "As::<Integer>")]
    window: u64,
    #[serde(with = "As::<Integer>")]
    horizon: u64,
    bonded: bool,
    #[serde(with = "As::<Integer>")]
    evidence_margin: u64,
    margins: Margins,
}

impl ModelTerms {
    const fn timing(self) -> WorkPaymentTiming {
        WorkPaymentTiming {
            admission_blocks: self.margins.admission,
            dispatch_blocks: self.margins.dispatch,
            delivery_blocks: self.margins.delivery,
            oracle_grace_blocks: self.margins.oracle_grace,
            response_window_ms: window_ms(self.window),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
struct Deadlines {
    #[serde(with = "As::<Integer>")]
    anchor: u64,
    #[serde(with = "As::<Integer>")]
    acceptance: u64,
    #[serde(with = "As::<Integer>")]
    dispatch: u64,
    #[serde(with = "As::<Integer>")]
    terminal: u64,
    #[serde(with = "As::<Integer>")]
    payment: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct Job {
    deadlines: Deadlines,
    results: BTreeSet<ResultTag>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Contest {
    #[serde(with = "As::<Integer>")]
    starts: u64,
    #[serde(with = "As::<Integer>")]
    responses: u64,
    opener: Role,
    #[serde(with = "As::<Integer>")]
    start_id: u64,
    #[serde(with = "As::<Integer>")]
    start_time: u64,
    #[serde(with = "As::<Integer>")]
    deadline: u64,
    #[serde(with = "As::<Integer>")]
    claim: u64,
    #[serde(with = "As::<Integer>")]
    scalar: u64,
    omission_proved: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Payment {
    life: Life,
    terms: ModelTerms,
    contest: Contest,
    #[serde(with = "As::<BTreeSet<Integer>>")]
    certificates: BTreeSet<u64>,
    #[serde(with = "As::<BTreeMap<Integer, Same>>")]
    jobs: BTreeMap<u64, Job>,
    #[serde(with = "As::<Integer>")]
    client_coins: u64,
    #[serde(with = "As::<Integer>")]
    provider_coins: u64,
    #[serde(with = "As::<Integer>")]
    fees: u64,
}

impl Payment {
    fn settled_payouts(&self) -> List<Payout, MAX_EDGE_OUTPUTS> {
        payouts(&[
            (PROVIDER, self.provider_coins * UNIT),
            (CLIENT, self.client_coins * UNIT),
        ])
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bond {
    life: BondLife,
    scope: ModelScope,
    route: Route,
    #[serde(with = "As::<Integer>")]
    lease: u8,
    #[serde(with = "As::<Integer>")]
    cutoff: u64,
    #[serde(with = "As::<Integer>")]
    locked: u64,
    #[serde(with = "As::<Integer>")]
    provider_coins: u64,
    #[serde(with = "As::<Integer>")]
    client_award_coins: u64,
    award_owner: Sink,
    #[serde(with = "As::<Integer>")]
    remainder_coins: u64,
    remainder_owner: Sink,
    #[serde(with = "As::<Integer>")]
    fees: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum Rejection {
    MissingEdge,
    OutputExists,
    Open(InvalidOpenReason),
    Move(InvalidMoveReason),
    Proof(InvalidProofReason),
}

impl Rejection {
    const fn from_error(error: &ApplyError) -> Option<Self> {
        match error {
            ApplyError::MissingEdge { .. } => Some(Self::MissingEdge),
            ApplyError::OutputExists { .. } => Some(Self::OutputExists),
            ApplyError::InvalidOpen { reason, .. } => Some(Self::Open(*reason)),
            ApplyError::InvalidMove { reason, .. } => Some(Self::Move(*reason)),
            ApplyError::InvalidProof { reason, .. } => Some(Self::Proof(*reason)),
            _ => None,
        }
    }
}

impl Bond {
    fn settled_payouts(&self) -> List<Payout, MAX_EDGE_OUTPUTS> {
        match self.life {
            BondLife::Recovered => recovery_payouts(self.scope, self.provider_coins * UNIT),
            BondLife::Slashed => payouts(&[
                (self.award_owner.key(), self.client_award_coins * UNIT),
                (self.remainder_owner.key(), self.remainder_coins * UNIT),
            ]),
            BondLife::BondUnopened | BondLife::BondLive => unreachable!("stake is live"),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct Model {
    #[serde(with = "As::<Integer>")]
    height: u64,
    #[serde(with = "As::<Integer>")]
    time: u64,
    #[serde(with = "As::<BTreeMap<Integer, Same>>")]
    payments: BTreeMap<u8, Payment>,
    bond: Bond,
    #[serde(rename = "fundingScope")]
    funding_scope: ModelScope,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum ModelScope {
    Plain,
    Scoped {
        #[serde(rename = "maxPrice", with = "As::<Integer>")]
        max_price: u64,
        #[serde(with = "As::<Integer>")]
        expiry: u64,
    },
}

impl ModelScope {
    const fn kernel(self) -> Option<LeaseScope> {
        match self {
            Self::Plain => None,
            Self::Scoped { max_price, expiry } => Some(LeaseScope {
                max_job_price: max_price * UNIT,
                expiry: BlockHeight::new(expiry),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Input {
    Init,
    OpenBond {
        route: Route,
        #[serde(with = "As::<Integer>")]
        horizon: u64,
    },
    OpenPayment {
        #[serde(with = "As::<Integer>")]
        id: u8,
        terms: ModelTerms,
    },
    DelegateFunding(ModelScope),
    OpenScopedBond {
        route: Route,
        #[serde(with = "As::<Integer>")]
        horizon: u64,
        scope: ModelScope,
    },
    OpenDelegatedPayment {
        #[serde(with = "As::<Integer>")]
        id: u8,
        terms: ModelTerms,
    },
    Authorize {
        #[serde(with = "As::<Integer>")]
        id: u8,
        #[serde(with = "As::<Integer>")]
        nonce: u64,
    },
    SignResult(SignedResult),
    Certify {
        #[serde(with = "As::<Integer>")]
        id: u8,
        #[serde(with = "As::<Integer>")]
        amount: u64,
    },
    Start {
        #[serde(with = "As::<Integer>")]
        id: u8,
        opener: Role,
        #[serde(with = "As::<Integer>")]
        amount: u64,
    },
    Respond {
        #[serde(with = "As::<Integer>")]
        id: u8,
        role: Role,
        #[serde(rename = "startId", with = "As::<Integer>")]
        start_id: u64,
        #[serde(with = "As::<Integer>")]
        amount: u64,
    },
    Freeze {
        #[serde(with = "As::<Integer>")]
        id: u8,
        #[serde(rename = "clientSigned")]
        client_signed: bool,
        #[serde(rename = "providerSigned")]
        provider_signed: bool,
        #[serde(with = "As::<Integer>")]
        earned: u64,
    },
    Adjudicate {
        #[serde(with = "As::<Integer>")]
        id: u8,
        #[serde(rename = "startId", with = "As::<Integer>")]
        start_id: u64,
        #[serde(with = "As::<Integer>")]
        scalar: u64,
    },
    Violate {
        witness: Witness,
        route: Route,
    },
    Recover,
    Tick(#[serde(with = "As::<Integer>")] u64),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct State {
    accepted: bool,
    last_input: Input,
    s: Model,
}

#[derive(Debug, Clone)]
struct BoundEdge {
    id: EdgeId,
    terms: Terms,
}

#[derive(Debug)]
pub(crate) struct Replay {
    kernel: KernelState<MapStore>,
    model: Model,
    bond: Option<BoundEdge>,
    stake_coin: CoinId,
    payments: BTreeMap<u8, BoundEdge>,
    starts: BTreeMap<u64, StartId>,
    commits: BTreeMap<(u8, u64, u64), hellas_kernel::PaymentContestCommitment>,
    certificates: BTreeMap<(u8, u64), (EarnedCertificate, PartyAuth)>,
    jobs: BTreeMap<(u8, u64), Deadlines>,
    results: BTreeSet<(u8, u64, ResultTag)>,
}

#[derive(Debug, Default)]
pub(crate) struct Runner;

impl itf::Runner for Runner {
    type ActualState = Replay;
    type ExpectedState = State;
    type Result = ();
    type Error = String;

    fn init(&mut self, expected: &State) -> Result<Replay, String> {
        assert!(expected.accepted && matches!(expected.last_input, Input::Init));
        Ok(Replay {
            kernel: map_state([
                Genesis::coin(coin_id(1), CLIENT, PAYMENT_SEED),
                Genesis::coin(coin_id(2), CLIENT, PAYMENT_SEED),
                Genesis::coin(STAKE_COIN, PROVIDER, STAKE + UNIT),
            ]),
            model: expected.s.clone(),
            bond: None,
            stake_coin: STAKE_COIN,
            payments: BTreeMap::new(),
            starts: BTreeMap::new(),
            commits: BTreeMap::new(),
            certificates: BTreeMap::new(),
            jobs: BTreeMap::new(),
            results: BTreeSet::new(),
        })
    }

    fn step(&mut self, actual: &mut Replay, expected: &State) -> Result<(), String> {
        actual.apply(expected)?;
        actual.model = expected.s.clone();
        Ok(())
    }

    fn result_invariant(&self, (): &(), _: &State) -> Result<bool, String> {
        // The event and change log are compared to the transition in apply.
        Ok(true)
    }

    fn state_invariant(&self, actual: &Replay, expected: &State) -> Result<bool, String> {
        actual.check_state(&expected.s)?;
        Ok(true)
    }
}

const fn window_ms(window: u64) -> ResponseWindow {
    // A model tick of 2 reaches a two-unit window exactly and is one
    // millisecond before a three-unit window.
    ResponseWindow::new(120_000 + (window - 2)).expect("bounded model response window")
}

const fn time_ms(time: u64) -> u64 {
    time * 60_000
}

fn signature(signer: Key, digest: hellas_kernel::PayloadHash) -> PartyAuth {
    witness(PartyKeys::sole(signer), Authority::Owner, digest)
}

const fn context(model: &Model, fees: Fees) -> Context {
    Context::with_fees(
        NETWORK,
        BlockHeight::new(model.height),
        time_ms(model.time),
        BlockHash::from_bytes([0; BlockHash::LENGTH]),
        fees,
    )
}

fn open_tx(
    coin: CoinId,
    terms: Terms,
    maker_authority: Authority,
    taker_authority: Authority,
) -> (BoundEdge, Tx, EventKind) {
    let funding = Funding::new(list(&[coin]), list(&[]));
    let id = Tx::edge_id_of(&funding, &terms);
    let parties = terms.parties();
    let tx = open(
        funding,
        terms.clone(),
        (parties.maker(), maker_authority),
        (parties.taker(), taker_authority),
    );
    (
        BoundEdge { id, terms },
        tx,
        EventKind::EdgeOpened {
            inputs: list(&[coin]),
            output: id,
        },
    )
}

fn close_event(edge: EdgeId, outputs: &List<Payout, MAX_EDGE_OUTPUTS>) -> EventKind {
    EventKind::EdgeClosed {
        input: edge,
        outputs: Tx::close_output_ids(edge, outputs),
    }
}

fn exact<T: std::fmt::Debug + PartialEq + ?Sized>(
    actual: &T,
    expected: &T,
    field: &str,
) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{field}: expected {expected:?}, got {actual:?}"))
    }
}

fn recovery_payouts(scope: ModelScope, value: u64) -> List<Payout, MAX_EDGE_OUTPUTS> {
    list(&[scope.kernel().map_or_else(
        || Payout::new(PROVIDER, value),
        |scope| Payout::lease_delegated(PROVIDER, OPERATOR, scope, value),
    )])
}

fn bond_open(
    stake_coin: CoinId,
    route: Route,
    horizon: u64,
    scope: ModelScope,
) -> (BoundEdge, Tx, EventKind) {
    let slash_outputs = route.payouts();
    let delegated = stake_coin != STAKE_COIN;
    let terms = Terms::work_stake_bond(WorkStakeBondTerms {
        parties: if delegated {
            Parties::new(
                PartyKeys::new(PROVIDER, OPERATOR, scope.kernel().map(|_| OPERATOR)),
                PartyKeys::sole(CLIENT),
            )
        } else {
            BOND_PARTIES
        },
        timeout: BlockHeight::new(horizon),
        timeout_outputs: recovery_payouts(scope, STAKE - UNIT),
        max_job_price: STAKE - UNIT,
        slash_route: hellas_kernel::WorkSlashRoute {
            client_award: slash_outputs.iter().next().copied(),
            remainder: *slash_outputs.iter().nth(1).expect("remainder"),
        },
    });
    let authority = if delegated {
        Authority::Signer
    } else {
        Authority::Owner
    };
    open_tx(stake_coin, terms, authority, Authority::Owner)
}

fn finish_payouts(amount: u64, penalty: bool, fee: u64) -> List<Payout, MAX_EDGE_OUTPUTS> {
    let provider = amount * UNIT + if penalty { OMISSION } else { 0 };
    payouts(&[(PROVIDER, provider), (CLIENT, FUNDING - provider - fee)])
}

fn recorded_pending(store: &MapStore, edge: EdgeId) -> Result<Option<PendingPaymentClose>, String> {
    let slot = pending_payment_close_slot(NETWORK, edge);
    match parse_pending_close(store.registry_chunk(slot), edge) {
        PendingSlot::Absent => Ok(None),
        PendingSlot::Present(record) => Ok(Some(record)),
        PendingSlot::Faulty(fault) => Err(format!("pending close is corrupt: {fault:?}")),
    }
}

impl Replay {
    fn payment_open(
        &self,
        id: u8,
        model: ModelTerms,
        provider_authority: Authority,
    ) -> (BoundEdge, Tx, EventKind) {
        let stake = if model.bonded {
            let bond = self
                .bond
                .as_ref()
                .expect("bonded trace opens the bond first");
            let hellas_kernel::TermsProfile::WorkStakeBond(terms) = bond.terms.profile() else {
                unreachable!("bond profile")
            };
            WorkPaymentStake::Bonded {
                bond_edge: bond.id,
                bond_terms: terms.clone(),
                evidence_blocks: model.evidence_margin,
            }
        } else {
            WorkPaymentStake::Unbonded {
                parties: PAYMENT_PARTIES,
                horizon: BlockHeight::new(model.horizon),
            }
        };
        let terms = Terms::work_payment(WorkPaymentTerms {
            timing: model.timing(),
            stake,
            private_policy_commitment: [id; 32],
            start_validity_blocks: 8,
            omission_bond: OMISSION,
        });
        open_tx(coin_id(id), terms, Authority::Owner, provider_authority)
    }

    fn apply(&mut self, trace: &State) -> Result<(), String> {
        let model = &trace.s;
        match trace.last_input {
            Input::Init => Err("second initial state".into()),
            Input::Tick(delta) => exact(
                &(model.height, model.time),
                &(self.model.height + 1, self.model.time + delta),
                "tick",
            ),
            Input::Authorize { id, nonce } => self.authorize_job(id, nonce, model),
            Input::SignResult(result) => {
                assert!(self.jobs.contains_key(&(result.channel, result.work_id)));
                assert!(
                    self.results
                        .insert((result.channel, result.work_id, result.body))
                );
                Ok(())
            }
            Input::Certify { id, amount } => {
                let payment = &self.payments[&id];
                let cert = EarnedCertificate::new(payment.id, payment.terms.hash(), amount * UNIT);
                let auth = signature(CLIENT, cert.digest(NETWORK));
                assert!(
                    self.certificates
                        .insert((id, amount), (cert, auth))
                        .is_none()
                );
                Ok(())
            }
            Input::DelegateFunding(scope) => self.delegate_funding(trace, scope),
            Input::OpenBond { route, horizon } => {
                self.open_bond(trace, route, horizon, ModelScope::Plain)
            }
            Input::OpenScopedBond {
                route,
                horizon,
                scope,
            } => self.open_bond(trace, route, horizon, scope),
            Input::OpenPayment { id, terms } => {
                self.open_payment(trace, id, terms, Authority::Owner)
            }
            Input::OpenDelegatedPayment { id, terms } => {
                self.open_payment(trace, id, terms, Authority::Signer)
            }
            Input::Start { id, opener, amount } => self.start(trace, id, opener, amount),
            Input::Respond {
                id,
                role,
                start_id,
                amount,
            } => self.respond(trace, id, role, start_id, amount),
            Input::Freeze {
                id,
                client_signed,
                provider_signed,
                earned,
            } => self.freeze(trace, id, client_signed, provider_signed, earned),
            Input::Adjudicate {
                id,
                start_id,
                scalar,
            } => {
                let pending = self.model.payments[&id].contest;
                let proof = Proof::adjudicated(self.commits[&(id, start_id, scalar)]);
                // Keep the outputs current even when the fixture supplies
                // a stale seal, so only the seal check can reject it.
                let outputs = finish_payouts(pending.scalar, pending.omission_proved, 0);
                self.close_payment(trace, id, proof, &outputs)
            }
            Input::Violate { witness, route } => self.violate(trace, witness, route),
            Input::Recover => {
                let bond = self.bond.as_ref().expect("recovery has a bond edge");
                let outputs = recovery_payouts(self.model.bond.scope, STAKE - UNIT);
                let tx = Tx::close(
                    bond.id,
                    Proof::timeout(bond.terms.clone(), None),
                    outputs.clone(),
                );
                let event = close_event(bond.id, &outputs);
                let slots = if self.model.bond.lease == 0 {
                    Vec::new()
                } else {
                    self.lease_mutation(false)
                };
                self.apply_tx(trace, BOND_FEES, &tx, Some(&event), &slots)
            }
        }
    }

    fn start(&mut self, trace: &State, id: u8, opener: Role, amount: u64) -> Result<(), String> {
        let model = &trace.s;
        let payment = &self.payments[&id];
        let certificate = self.certificates.get(&(id, amount)).cloned();
        let validity = (model.height, model.height);
        let digest = start_digest(
            NETWORK,
            payment.id,
            payment.terms.hash(),
            opener.party(),
            validity,
            certificate.as_ref().map_or_else(
                || no_earned_digest(payment.id, payment.terms.hash()),
                |(cert, _)| cert.digest(NETWORK),
            ),
        );
        let start = PaymentCloseStart::new(
            payment.id,
            payment.terms.clone(),
            opener.party(),
            validity,
            certificate,
            signature(opener.key(), digest),
        );
        let edge = payment.id;
        self.apply_tx(
            trace,
            PAYMENT_FEES,
            &Tx::move_action(Move::StartPaymentClose(start)),
            None,
            &[(pending_payment_close_slot(NETWORK, edge), true)],
        )?;
        if trace.accepted {
            let symbolic_id = model.payments[&id].contest.start_id;
            self.starts
                .insert(symbolic_id, start_id(digest, model.height));
            self.save_commit(model, id)?;
        }
        Ok(())
    }

    fn respond(
        &mut self,
        trace: &State,
        id: u8,
        role: Role,
        start_id: u64,
        amount: u64,
    ) -> Result<(), String> {
        let model = &trace.s;
        let payment = &self.payments[&id];
        let edge = payment.id;
        let actual_start = self
            .starts
            .get(&start_id)
            .copied()
            .unwrap_or(StartId::from_bytes([0; StartId::LENGTH]));
        let certificate = self.certificates[&(id, amount)].clone();
        let digest = response_digest(
            NETWORK,
            edge,
            payment.terms.hash(),
            actual_start,
            role.party(),
            certificate.0.digest(NETWORK),
        );
        let response = PaymentCloseResponse::new(
            edge,
            actual_start,
            role.party(),
            certificate,
            signature(role.key(), digest),
        );
        self.apply_tx(
            trace,
            PAYMENT_FEES,
            &Tx::move_action(Move::RespondPaymentClose(response)),
            None,
            &[(pending_payment_close_slot(NETWORK, edge), true)],
        )?;
        if trace.accepted {
            self.save_commit(model, id)?;
        }
        Ok(())
    }

    fn freeze(
        &mut self,
        trace: &State,
        id: u8,
        client_signed: bool,
        provider_signed: bool,
        earned: u64,
    ) -> Result<(), String> {
        let payment = &self.payments[&id];
        let validity = (trace.s.height, trace.s.height);
        let digest = freeze_digest(
            NETWORK,
            payment.id,
            payment.terms.hash(),
            earned * UNIT,
            validity,
        );
        let client_auth = signature(if client_signed { CLIENT } else { OTHER }, digest);
        // The model's unauthenticated provider is a correctly signed
        // statement in a different network domain here.
        let provider_digest = if provider_signed {
            digest
        } else {
            freeze_digest(
                FOREIGN_NETWORK,
                payment.id,
                payment.terms.hash(),
                earned * UNIT,
                validity,
            )
        };
        let provider_auth = signature(PROVIDER, provider_digest);
        let proof = Proof::freeze(earned * UNIT, validity, client_auth, provider_auth);
        let contest = self.model.payments[&id].contest;
        let penalty =
            contest.starts > 0 && contest.opener == Role::Client && earned > contest.claim;
        self.close_payment(trace, id, proof, &finish_payouts(earned, penalty, UNIT))
    }

    fn close_payment(
        &mut self,
        trace: &State,
        id: u8,
        proof: Proof,
        outputs: &List<Payout, MAX_EDGE_OUTPUTS>,
    ) -> Result<(), String> {
        let edge = self.payments[&id].id;
        let tx = Tx::close(edge, proof, outputs.clone());
        let event = close_event(edge, outputs);
        let slots = if self.model.payments[&id].contest.starts == 0 {
            Vec::new()
        } else {
            vec![(pending_payment_close_slot(NETWORK, edge), false)]
        };
        self.apply_tx(trace, PAYMENT_FEES, &tx, Some(&event), &slots)
    }

    fn lease_mutation(&self, write: bool) -> Vec<(RegistryChunkId, bool)> {
        let edge = self.bond.as_ref().expect("lease has bond").id;
        vec![(bond_lease_slot(NETWORK, edge), write)]
    }

    fn save_commit(&mut self, model: &Model, id: u8) -> Result<(), String> {
        let edge = &self.payments[&id];
        let record = recorded_pending(self.kernel.store(), edge.id)?
            .ok_or_else(|| format!("payment {id} has no pending close"))?;
        let contest = model.payments[&id].contest;
        self.commits.insert(
            (id, contest.start_id, contest.scalar),
            record.contest_commitment(NETWORK, edge.id, edge.terms.hash()),
        );
        Ok(())
    }

    fn authorize_job(&mut self, id: u8, nonce: u64, model: &Model) -> Result<(), String> {
        let payment = &model.payments[&id];
        let expected = payment.jobs[&nonce].deadlines;
        let derived = payment
            .terms
            .timing()
            .deadlines(
                BlockHeight::new(model.height),
                BlockHeight::new(payment.terms.horizon),
            )
            .ok_or_else(|| format!("payment {id} job {nonce}: deadline derivation rejected"))?;
        let derived = Deadlines {
            anchor: model.height,
            acceptance: derived.acceptance.get(),
            dispatch: derived.dispatch.get(),
            terminal: derived.terminal.get(),
            payment: derived.payment.get(),
        };
        exact(&derived, &expected, "job deadlines")?;
        assert!(self.jobs.insert((id, nonce), derived).is_none());
        Ok(())
    }

    fn apply_tx(
        &mut self,
        trace: &State,
        fees: Fees,
        tx: &Tx,
        event: Option<&EventKind>,
        slots: &[(RegistryChunkId, bool)],
    ) -> Result<(), String> {
        let before = (!trace.accepted).then(|| self.kernel.store().clone());
        let result = self
            .kernel
            .apply(context(&trace.s, fees), &FAKE_VERIFIER, tx);
        if let Some(before) = before {
            let error = result
                .err()
                .ok_or_else(|| format!("kernel accepted rejected {:?}", trace.last_input))?;
            exact(
                &Rejection::from_error(&error),
                &Some(self.expected_rejection(trace)),
                &format!("rejection for {:?}: {error:?}", trace.last_input),
            )?;
            return exact(
                &self.kernel.store().clone(),
                &before,
                "rejected step snapshot",
            );
        }
        let outcome =
            result.map_err(|error| format!("kernel rejected {:?}: {error:?}", trace.last_input))?;
        self.check_outcome(&outcome, event, slots)
    }

    fn delegate_funding(&mut self, trace: &State, scope: ModelScope) -> Result<(), String> {
        let inputs = list(&[self.stake_coin]);
        let value = STAKE + UNIT;
        let outputs = list(&[scope.kernel().map_or_else(
            || Payout::delegated(PROVIDER, Some(OPERATOR), value),
            |scope| Payout::lease_delegated(PROVIDER, OPERATOR, scope, value),
        )]);
        let hash = Reshape::payload_hash(NETWORK, &inputs, &outputs);
        let ids = Reshape::output_ids(NETWORK, &inputs, &outputs);
        let event = EventKind::CoinsReshaped {
            inputs: inputs.clone(),
            outputs: ids.clone(),
        };
        let tx = Tx::Owner(Reshape::new(
            inputs,
            outputs,
            Auth::native(Sig::placeholder(PROVIDER, hash)),
        ));
        self.apply_tx(trace, Fees::new(0, 0, 0, 0), &tx, Some(&event), &[])?;
        self.stake_coin = ids.as_slice()[0];
        Ok(())
    }

    fn open_bond(
        &mut self,
        trace: &State,
        route: Route,
        horizon: u64,
        scope: ModelScope,
    ) -> Result<(), String> {
        let (edge, tx, event) = bond_open(self.stake_coin, route, horizon, scope);
        self.apply_tx(trace, BOND_FEES, &tx, Some(&event), &[])?;
        if trace.accepted {
            self.bond = Some(edge);
        }
        Ok(())
    }

    fn open_payment(
        &mut self,
        trace: &State,
        id: u8,
        terms: ModelTerms,
        provider_authority: Authority,
    ) -> Result<(), String> {
        let (edge, tx, event) = self.payment_open(id, terms, provider_authority);
        let lease_slots = if terms.bonded {
            self.lease_mutation(true)
        } else {
            Vec::new()
        };
        self.apply_tx(trace, PAYMENT_FEES, &tx, Some(&event), &lease_slots)?;
        if trace.accepted {
            self.payments.insert(id, edge);
        }
        Ok(())
    }

    fn expected_rejection(&self, trace: &State) -> Rejection {
        use InvalidMoveReason as M;
        use InvalidOpenReason as O;
        use InvalidProofReason as P;
        use Rejection::{MissingEdge, Move, Open, OutputExists, Proof};

        let bond = &self.model.bond;
        match trace.last_input {
            Input::OpenPayment { terms, .. } if terms.bonded && bond.life != BondLife::BondLive => {
                MissingEdge
            }
            Input::OpenPayment { terms, .. } if terms.bonded && bond.lease != 0 => {
                Open(O::WorkBondAlreadyLeased)
            }
            Input::OpenPayment { .. } => Open(O::WorkTimingOutOfRange),
            Input::OpenDelegatedPayment { .. } if bond.lease != 0 => Open(O::WorkBondAlreadyLeased),
            Input::OpenDelegatedPayment { .. } | Input::OpenScopedBond { .. } => {
                Open(O::BondLeaseRequiresOwner)
            }
            Input::Start { .. } => Move(M::ClosePending),
            Input::Respond {
                id,
                role,
                start_id,
                amount,
            } => {
                let contest = self.model.payments[&id].contest;
                Move(match () {
                    () if start_id != contest.start_id => M::StartIdMismatch,
                    () if role == Role::Client => M::ResponderNotBeneficiary,
                    () if contest.responses != 0 => M::AlreadyResponded,
                    () if trace.s.time >= contest.deadline => M::ResponseWindowClosed,
                    () if amount <= contest.scalar => M::CertificateNotIncreasing,
                    () => M::BadSignature,
                })
            }
            Input::Freeze { id, earned, .. } => {
                if earned < self.model.payments[&id].contest.scalar {
                    Proof(P::FreezeBelowSettled)
                } else {
                    Proof(P::BadSignature)
                }
            }
            Input::Adjudicate { id, .. } => {
                let contest = self.model.payments[&id].contest;
                if contest.responses == 0 && trace.s.time < contest.deadline {
                    Proof(P::ResponseWindowOpen)
                } else {
                    Proof(P::ContestMismatch)
                }
            }
            Input::Violate { .. } if bond.life == BondLife::Slashed => OutputExists,
            Input::Recover if bond.life == BondLife::Recovered => OutputExists,
            Input::Violate { .. } | Input::Recover if bond.life != BondLife::BondLive => {
                MissingEdge
            }
            Input::Violate { .. } if trace.s.height >= bond.cutoff => Proof(P::ProofExpired),
            Input::Violate { route, .. } if route != bond.route => Proof(P::PayoutMismatch),
            Input::Violate { .. } => Proof(P::InvalidViolation),
            Input::Recover => Proof(P::TimeoutNotReached),
            input => panic!("no transaction rejection for {input:?}"),
        }
    }

    fn check_outcome(
        &self,
        outcome: &ApplyOutcome,
        event: Option<&EventKind>,
        slots: &[(RegistryChunkId, bool)],
    ) -> Result<(), String> {
        exact(
            &outcome.public_event().map(hellas_kernel::Event::kind),
            &event,
            "public event",
        )?;
        let mutations = outcome
            .registry()
            .iter()
            .map(|mutation| (mutation.id(), mutation.chunk().is_some()))
            .collect::<Vec<_>>();
        exact(mutations.as_slice(), slots, "ordered registry mutations")?;
        for mutation in outcome.registry() {
            exact(
                &mutation.chunk(),
                &self.kernel.store().registry_chunk(mutation.id()),
                "registry mutation bytes",
            )?;
        }
        Ok(())
    }
}

impl Replay {
    fn work_terms(&self, id: u8) -> (&BoundEdge, &WorkPaymentTerms) {
        let edge = &self.payments[&id];
        let hellas_kernel::TermsProfile::WorkPayment(terms) = edge.terms.profile() else {
            unreachable!("payment profile")
        };
        (edge, terms)
    }

    fn authorization(&self, id: u8, nonce: u64) -> hellas_kernel::WorkAuthorization {
        let (edge, terms) = self.work_terms(id);
        crate::support::work_authorization(
            terms.channel_id(NETWORK, edge.id),
            nonce,
            BlockHeight::new(self.jobs[&(id, nonce)].anchor),
            UNIT,
        )
    }

    fn signed_result(&self, result: SignedResult) -> hellas_kernel::SignedWorkResult {
        assert!(
            self.results
                .contains(&(result.channel, result.work_id, result.body))
        );
        let auth = self.authorization(result.channel, result.work_id);
        let variant = match result.body {
            ResultTag::Finished => 10,
            ResultTag::OtherFinish => 11,
            ResultTag::Failed => 12,
            ResultTag::Nonconforming => 13,
        };
        let outcome = if result.body == ResultTag::Failed {
            hellas_kernel::WorkResultOutcome::Failed
        } else {
            hellas_kernel::WorkResultOutcome::Finished
        };
        let mut record = crate::support::work_result(
            &auth,
            auth.work_id(NETWORK, auth.channel_id),
            variant,
            outcome,
        );
        record.transcript_content.bytes += u64::from(result.body == ResultTag::Nonconforming);
        let hash = hellas_kernel::PayloadHash::from_bytes(
            record.digest(NETWORK, auth.channel_id).into_bytes(),
        );
        hellas_kernel::SignedWorkResult {
            result: record,
            signature: hellas_kernel::Sig::placeholder(PROVIDER, hash),
        }
    }

    fn violate(&mut self, trace: &State, witness: Witness, route: Route) -> Result<(), String> {
        use hellas_kernel::{PayloadHash, Sig, WorkViolation, WorkViolationKind};

        let authorization = self.authorization(witness.channel, witness.work_id);
        let work_id = PayloadHash::from_bytes(
            authorization
                .work_id(NETWORK, authorization.channel_id)
                .into_bytes(),
        );
        let evidence = WorkViolation {
            authorization,
            client_signature: Sig::placeholder(CLIENT, work_id),
            provider_signature: Sig::placeholder(PROVIDER, work_id),
            first: self.signed_result(witness.first),
            kind: match witness.kind {
                ProofKind::Equivocation => {
                    WorkViolationKind::Equivocation(self.signed_result(witness.second))
                }
                ProofKind::TermsViolation | ProofKind::ReservedCatena => {
                    WorkViolationKind::TermsViolation
                }
            },
        };
        let (_, payment_terms) = self.work_terms(witness.channel);
        let proof = Proof::Violation {
            payment_terms: payment_terms.clone(),
            evidence,
        };
        if matches!(witness.kind, ProofKind::ReservedCatena) {
            assert!(!trace.accepted, "the model reserves the Catena proof tag");
            let mut bytes = vec![0; proof.encoded_size()];
            proof.encode_to(&mut BufferWriter::new(&mut bytes));
            *bytes.last_mut().expect("terms-violation proof kind") =
                WorkViolationKind::RESERVED_CATENA_TAG;
            return exact(
                &Proof::decode_exact(&bytes),
                &Err(DecodeError::InvalidTag {
                    tag: WorkViolationKind::RESERVED_CATENA_TAG,
                }),
                "reserved Catena proof decoding",
            );
        }
        let bond = self.bond.as_ref().map_or_else(
            || bond_open(STAKE_COIN, route, 6, ModelScope::Plain).0.id,
            |edge| edge.id,
        );
        let outputs = route.payouts();
        let tx = Tx::close(bond, proof, outputs.clone());
        let event = close_event(bond, &outputs);
        let slots = if self.model.bond.lease == 0 {
            Vec::new()
        } else {
            self.lease_mutation(false)
        };
        self.apply_tx(trace, BOND_FEES, &tx, Some(&event), &slots)
    }

    fn check_state(&self, expected: &Model) -> Result<(), String> {
        let store = self.kernel.store();
        let mut coins = BTreeMap::new();
        let mut edges = BTreeSet::new();
        let mut registry = BTreeSet::new();

        for (&id, payment) in &expected.payments {
            match payment.life {
                Life::Unopened => {
                    coins.insert(coin_id(id), (CLIENT, PAYMENT_SEED, None, None));
                    continue;
                }
                Life::Live => {
                    let edge = &self.payments[&id];
                    edges.insert(edge.id);
                    check_edge(store, edge, PAYMENT_BUDGET, 2 * UNIT, PAYMENT_FEES)?;
                    let slot = pending_payment_close_slot(NETWORK, edge.id);
                    if payment.contest.starts != 0 {
                        let record = recorded_pending(store, edge.id)?
                            .ok_or_else(|| format!("payment {id} has no pending close"))?;
                        self.check_contest(edge, payment, record)?;
                        registry.insert(slot);
                    }
                }
                Life::Closed => {
                    let edge = &self.payments[&id];
                    add_payouts(
                        &mut coins,
                        edge.id,
                        &payment.settled_payouts(),
                        PAYMENT_BUDGET,
                        (payment.fees + 1) * UNIT,
                    )?;
                }
            }
            let certificates: BTreeSet<_> = self
                .certificates
                .keys()
                .filter_map(|&(channel, amount)| (channel == id).then_some(amount))
                .collect();
            exact(
                &certificates,
                &payment.certificates,
                "durable certificate amounts",
            )?;
            for (&nonce, job) in &payment.jobs {
                exact(
                    &self.jobs.get(&(id, nonce)).copied(),
                    &(job.deadlines.anchor != 0).then_some(job.deadlines),
                    "saved deadlines",
                )?;
                let results: BTreeSet<_> = self
                    .results
                    .iter()
                    .filter_map(|&(channel, work, result)| {
                        (channel == id && work == nonce).then_some(result)
                    })
                    .collect();
                exact(&results, &job.results, "signed result records")?;
            }
        }

        self.check_bond(expected, &mut coins, &mut edges, &mut registry)?;

        let actual_coins = store
            .coins()
            .map(|(id, coin)| {
                (
                    id,
                    (
                        coin.owner(),
                        coin.value(),
                        coin.delegate(),
                        coin.delegation().scope(),
                    ),
                )
            })
            .collect();
        exact(&actual_coins, &coins, "live coins")?;
        exact(
            &store.edges().map(|(id, _)| id).collect(),
            &edges,
            "live edges",
        )?;
        exact(
            &store.registry_chunks().map(|(id, _)| id).collect(),
            &registry,
            "live registry slots",
        )
    }

    fn check_bond(
        &self,
        expected: &Model,
        coins: &mut BTreeMap<CoinId, CoinView>,
        edges: &mut BTreeSet<EdgeId>,
        registry: &mut BTreeSet<RegistryChunkId>,
    ) -> Result<(), String> {
        match expected.bond.life {
            BondLife::BondUnopened => {
                coins.insert(
                    self.stake_coin,
                    (
                        PROVIDER,
                        STAKE + UNIT,
                        (self.stake_coin != STAKE_COIN).then_some(OPERATOR),
                        expected.funding_scope.kernel(),
                    ),
                );
            }
            BondLife::BondLive => {
                let edge = self.bond.as_ref().expect("live bond");
                edges.insert(edge.id);
                check_edge(
                    self.kernel.store(),
                    edge,
                    expected.bond.locked * UNIT,
                    UNIT,
                    BOND_FEES,
                )?;
            }
            BondLife::Slashed | BondLife::Recovered => {
                let edge = self.bond.as_ref().expect("settled bond");
                add_payouts(
                    coins,
                    edge.id,
                    &expected.bond.settled_payouts(),
                    STAKE,
                    expected.bond.fees * UNIT,
                )?;
            }
        }

        if let Some(edge) = &self.bond {
            let slot = bond_lease_slot(NETWORK, edge.id);
            self.check_lease(expected, edge, slot)?;
            registry.extend((expected.bond.lease != 0).then_some(slot));
        }

        Ok(())
    }

    fn check_lease(
        &self,
        expected: &Model,
        edge: &BoundEdge,
        slot: RegistryChunkId,
    ) -> Result<(), String> {
        let lease = parse_bond_lease(self.kernel.store().registry_chunk(slot), edge.id)
            .map_err(|fault| format!("invalid bond lease slot: {fault:?}"))?;
        let id = expected.bond.lease;
        let expected_lease = (id != 0).then(|| {
            let payment = &self.payments[&id];
            (
                edge.id,
                payment.id,
                payment.terms.hash(),
                expected.bond.cutoff,
            )
        });
        exact(
            &lease.map(|lease| {
                (
                    lease.bond_edge(),
                    lease.payment_edge(),
                    lease.payment_terms_hash(),
                    lease.filing_cutoff(),
                )
            }),
            &expected_lease,
            "single bond lease slot (bond, payment, terms hash, cutoff)",
        )
    }

    fn check_contest(
        &self,
        edge: &BoundEdge,
        payment: &Payment,
        record: PendingPaymentClose,
    ) -> Result<(), String> {
        let contest = payment.contest;
        let start_time = time_ms(contest.start_time);
        let window = contest.deadline - contest.start_time;
        let owner_signed = [
            contest.opener == Role::Client,
            contest.opener == Role::Provider || contest.responses != 0,
        ];
        exact(
            &(
                record.payment_edge(),
                record.opener_role(),
                record.start_id(),
                record.response_deadline_ms(),
                record.start_cumulative(),
                record.final_cumulative(),
                record.responded(),
                record.penalty_due(),
                record.penalty_amount(),
                record.owner_signed(),
            ),
            &(
                edge.id,
                contest.opener.party(),
                self.starts[&contest.start_id],
                start_time + window_ms(window).get(),
                contest.claim * UNIT,
                contest.scalar * UNIT,
                contest.responses != 0,
                contest.omission_proved,
                OMISSION,
                owner_signed,
            ),
            "contest (edge, opener, start id, deadline, opening and current scalars, response, penalty proof and amount, owner signatures)",
        )
    }
}

fn check_edge(
    store: &MapStore,
    edge: &BoundEdge,
    locked: u64,
    reserve: u64,
    fees: Fees,
) -> Result<(), String> {
    let live = store
        .edge(edge.id)
        .ok_or_else(|| format!("no edge {:?}", edge.id))?;
    exact(&live.terms(), &edge.terms.hash(), "edge terms hash")?;
    exact(&live.parties(), &edge.terms.parties(), "edge parties")?;
    exact(&live.timeout(), &edge.terms.timeout(), "edge timeout")?;
    exact(
        &live.allowed_closes(),
        &edge.terms.allowed_closes(),
        "edge close kinds",
    )?;
    exact(&live.close_fees(), &fees, "edge fee schedule")?;
    exact(&live.reserve(), &reserve, "edge reserve")?;
    exact(&live.value(), &(locked - reserve), "edge principal")
}

fn add_payouts(
    coins: &mut BTreeMap<CoinId, CoinView>,
    edge: EdgeId,
    payouts: &List<Payout, MAX_EDGE_OUTPUTS>,
    open_value: u64,
    fees: u64,
) -> Result<(), String> {
    let total: u64 = payouts.iter().map(|payout| payout.value()).sum();
    exact(&(open_value - total), &fees, "settlement fee")?;
    let ids = Tx::close_output_ids(edge, payouts);
    for (&id, payout) in ids.iter().zip(payouts.iter()) {
        assert!(
            coins
                .insert(
                    id,
                    (
                        payout.owner(),
                        payout.value(),
                        payout.delegate(),
                        payout.lease_scope()
                    )
                )
                .is_none()
        );
    }
    Ok(())
}
