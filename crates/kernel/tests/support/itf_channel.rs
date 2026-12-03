#![allow(clippy::redundant_pub_crate)]

//! Replay the consensus-visible part of each symmetric channel trace in both side orders.
use std::collections::BTreeMap;

use hellas_kernel::{
    ApplyError, Authority, Batch, BlockHash, BlockHeight, ChannelAction, ChannelRecord,
    ChannelTerms, ChannelTiming, Coin, CoinDelegation, CoinId, Context, DepositScope, EdgeId,
    Encode, EventKind, Fees, Funding, InvalidMoveReason, InvalidProofReason, Key, LaneCert, List,
    MAX_EDGE_OUTPUTS, Move, Parties, PartyAuth, PartyKeys, PayloadHash, Payout, PayoutDestination,
    Penalty, PenaltyRoute, Proof, RegistryMutation, Side, SideTerms, Sig, SignedLane,
    SignedWorkResult, StartId, StartKind, State as KernelState, Store, Terms, Tx, Validity,
    WorkAuthorization, WorkResultOutcome, WorkViolation, WorkViolationKind, agreed_digest,
    channel_record_slot, concede_digest, consent_digest, contest_digest, exit_digest,
    parse_channel_record, raise_digest, settle, start_digest,
};
use itf::de::{As, Integer};
use serde::Deserialize;

use crate::support::{
    FAKE_VERIFIER, NETWORK, coin_id, key, list, map_store::MapStore, witness, work_authorization,
    work_result,
};

const MODEL_OPEN_AND_RENT: u64 = 9;
const KERNEL_OPEN_CHARGE: u64 = 34;
// Embed both scaled model boundaries in the concrete u64 height domain.
const fn kernel_height(n: u64) -> BlockHeight {
    BlockHeight::new(match n {
        255 => u64::MAX,
        33..255 => hellas_kernel::MAX_EDGE_LIFETIME_BLOCKS + n - 32,
        _ => n,
    })
}

const FEES: Fees = Fees::new(2, 0, 1, 1);
type Outputs = List<Payout, MAX_EDGE_OUTPUTS>;

// The Rust side reads only public observations and the inputs needed to build transactions.
// Certificates, job signatures and previously signed messages are retained by the replay.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Destination {
    EmptyDest,
    Own(bool),
    Outside(#[serde(with = "As::<Integer>")] u8),
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bounds {
    #[serde(with = "As::<Integer>")]
    max_deposit: u64,
    #[serde(with = "As::<Integer>")]
    max_award: u64,
    remainder: Destination,
    #[serde(with = "As::<Integer>")]
    max_job_price: u64,
    #[serde(with = "As::<Integer>")]
    expiry: u64,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Scope {
    NoDeleg,
    Plain,
    Scoped(Bounds),
}

#[derive(Debug, Clone, Copy, Deserialize)]
struct Charge {
    #[serde(with = "As::<Integer>")]
    understate: u64,
    #[serde(with = "As::<Integer>")]
    violation: u64,
    #[serde(with = "As::<Integer>")]
    miss: u64,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Policy {
    #[serde(with = "As::<Integer>")]
    cap: u64,
    #[serde(with = "As::<Integer>")]
    deposit: u64,
    #[serde(with = "As::<Integer>")]
    job_price_max: u64,
    #[serde(with = "As::<Integer>")]
    award: u64,
    dest: Destination,
    penalty: Charge,
}

#[derive(Debug, Clone, Copy, Deserialize)]
struct InputCoin {
    #[serde(with = "As::<Integer>")]
    value: u64,
    delegation: Scope,
    owned: bool,
    #[serde(rename = "toSigner")]
    to_signer: bool,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(
    clippy::struct_excessive_bools,
    reason = "these are independent fields of the model witness"
)]
struct Consent {
    owner: bool,
    signed_owner: bool,
    own_slot: bool,
    signed: bool,
}

impl Consent {
    const fn authority(self) -> Authority {
        if self.owner {
            Authority::Owner
        } else {
            Authority::Signer
        }
    }
    fn raw(self, side: Side, party: PartyKeys, body: PayloadHash) -> Sig {
        if !self.signed {
            return Sig::default();
        }
        let slot = if self.own_slot { side } else { side.other() };
        let signed_as = if self.signed_owner {
            Authority::Owner
        } else {
            Authority::Signer
        };
        Sig::placeholder(
            party.key(signed_as),
            consent_digest(NETWORK, body, slot, signed_as),
        )
    }
}

#[derive(Debug, Deserialize)]
struct Funds {
    coins: Vec<InputCoin>,
    payout: Scope,
    auth: Consent,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Offer {
    aliased: bool,
    terms: Policy,
    fee_payer: bool,
    funds: Funds,
}

#[derive(Debug, Clone, Copy, Deserialize)]
struct Timing {
    #[serde(with = "As::<Integer>")]
    horizon: u64,
    #[serde(with = "As::<Integer>")]
    w: u64,
    #[serde(with = "As::<Integer>")]
    e: u64,
    #[serde(with = "As::<Integer>")]
    filing: u64,
    #[serde(with = "As::<Integer>")]
    admission: u64,
    #[serde(with = "As::<Integer>")]
    dispatch: u64,
    #[serde(with = "As::<Integer>")]
    delivery: u64,
    #[serde(with = "As::<Integer>")]
    grace: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Proposal {
    terms: Timing,
    a: Offer,
    b: Offer,
    same_owner: bool,
}

#[derive(Debug, Copy, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Statement {
    #[serde(with = "As::<Integer>")]
    own: u64,
    #[serde(with = "As::<Integer>")]
    owed: u64,
    #[serde(with = "As::<Integer>")]
    from_height: u64,
    #[serde(with = "As::<Integer>")]
    through: u64,
    auth: Consent,
}

impl Statement {
    const fn validity(self) -> Validity {
        Validity {
            from: self.from_height,
            through: self.through,
        }
    }
}

#[derive(Debug, Copy, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Answer {
    #[serde(with = "As::<Integer>")]
    amount: u64,
    #[serde(with = "As::<Integer>")]
    start_id: u64,
    signer_is_mover: bool,
    payer_is_other: bool,
    owner: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Message {
    OpenEdge(Box<Proposal>),
    Mine(#[serde(with = "As::<Integer>")] u64),
    Authorize {
        #[serde(with = "As::<Integer>")]
        id: u64,
        #[serde(with = "As::<Integer>")]
        price: u64,
        #[serde(with = "As::<Integer>")]
        anchor: u64,
        worker: Consent,
        payer: Consent,
    },
    SignResult {
        #[serde(with = "As::<Integer>")]
        id: u64,
        #[serde(with = "As::<Integer>")]
        body: u64,
    },
    Certify {
        #[serde(with = "As::<Integer>")]
        n: u64,
    },
    Persist(#[serde(with = "As::<Integer>")] u64),
    Observe,
    SignStart(Statement),
    SubmitStart,
    Expire,
    Raise(Answer),
    Concede(Answer),
    Exit(Answer),
    Violate {
        #[serde(rename = "ownJob")]
        own_job: bool,
        #[serde(with = "As::<Integer>")]
        id: u64,
        equivocation: bool,
    },
    SignAgreed(Statement),
    Agreed,
    Contested(#[serde(with = "As::<Integer>")] u64),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Event {
    side_b: bool,
    msg: Message,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Input {
    Genesis,
    Apply(Event),
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Life {
    Unopened,
    Live,
    Closed,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Kind {
    Absent,
    SignedStart,
    Expiry,
    Evidence,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Turn {
    NoTurn,
    Unresolved,
    Responded,
    Conceded,
    DefaultedAt,
    Waived,
}

#[derive(Debug, Deserialize)]
struct Bill {
    #[serde(with = "As::<Integer>")]
    remainder: u64,
    dest: Destination,
}

#[derive(Debug, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent flags in the Quint party witness"
)]
struct Party {
    #[serde(with = "As::<Integer>")]
    lane: u64,
    #[serde(with = "As::<Integer>")]
    claim: u64,
    #[serde(with = "As::<Integer>")]
    paid: u64,
    payout: Scope,
    bill: Bill,
    how: Turn,
    opener: bool,
    observed: bool,
    exited: bool,
    slashed: bool,
    #[serde(with = "As::<Integer>")]
    deadline: u64,
}

#[derive(Debug, Deserialize)]
struct Model {
    life: Life,
    kind: Kind,
    #[serde(with = "As::<Integer>")]
    height: u64,
    #[serde(with = "As::<Integer>")]
    t0: u64,
    #[serde(with = "As::<Integer>")]
    revision: u64,
    a: Party,
    b: Party,
}

impl Model {
    fn commitment(&self) -> u64 {
        let due = |x: &Party| u64::from(x.how == Turn::Unresolved && self.height >= x.deadline);
        3 * self.revision + due(&self.a) + due(&self.b)
    }
}

#[derive(Debug, Deserialize)]
struct Accounts {
    #[serde(with = "As::<Integer>")]
    total: u64,
    #[serde(with = "As::<Integer>")]
    fees: u64,
}

#[derive(Debug, Deserialize)]
pub(super) struct State {
    s: Model,
    input: Input,
    refusal: String,
    accounts: Accounts,
}

fn owner(side: Side, same: bool) -> Key {
    if same || side == Side::A {
        key(1)
    } else {
        key(2)
    }
}
fn signer(side: Side, same: bool, aliases: [bool; 2]) -> Key {
    if *side.get(&aliases) {
        owner(side, same)
    } else if side == Side::A {
        key(3)
    } else {
        key(4)
    }
}

impl Destination {
    fn concrete(self, side: Side, same: bool, aliases: [bool; 2]) -> Option<PayoutDestination> {
        let (owner, delegation) = match self {
            Self::EmptyDest => return None,
            Self::Own(delegated) => (
                owner(side, same),
                CoinDelegation::plain(delegated.then(|| signer(side, same, aliases))),
            ),
            Self::Outside(index) => (key(20 + index), CoinDelegation::None),
        };
        Some(PayoutDestination { owner, delegation })
    }
}
impl Scope {
    fn concrete(self, side: Side, same: bool, aliases: [bool; 2]) -> CoinDelegation {
        match self {
            Self::NoDeleg => CoinDelegation::None,
            Self::Plain => CoinDelegation::Plain(signer(side, same, aliases)),
            Self::Scoped(b) => CoinDelegation::Scoped(
                signer(side, same, aliases),
                DepositScope {
                    max_deposit: b.max_deposit,
                    max_award: b.max_award,
                    max_job_price: b.max_job_price,
                    expiry: BlockHeight::new(b.expiry),
                    remainder: PayoutDestination::commitment(
                        b.remainder.concrete(side, same, aliases),
                    ),
                },
            ),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Slots {
    first: Side,
}
impl Slots {
    const fn physical(self, side_b: bool) -> Side {
        if side_b {
            self.first.other()
        } else {
            self.first
        }
    }
    fn in_order<T>(self, a: T, b: T) -> [T; 2] {
        if self.first == Side::A {
            [a, b]
        } else {
            [b, a]
        }
    }
}

struct Agreement {
    record: Option<ChannelRecord>,
    height: u64,
    contest: PayloadHash,
    lanes: [u64; 2],
    validity: Validity,
    auth: PartyAuth,
}

struct Replay {
    kernel: KernelState<MapStore>,
    slots: Slots,
    terms: ChannelTerms,
    edge: EdgeId,
    funding: Funding,
    initial: BTreeMap<CoinId, Coin>,
    funding_auth: [Consent; 2],
    aliases: [bool; 2],
    commitments: BTreeMap<u64, PayloadHash>,
    same_owner: bool,
    certificates: BTreeMap<(Side, u64), SignedLane>,
    starts: BTreeMap<Side, ChannelAction>,
    agreements: BTreeMap<Side, Agreement>,
    jobs: BTreeMap<(Side, u64), (WorkAuthorization, [Sig; 2])>,
    results: BTreeMap<(Side, u64, u64), SignedWorkResult>,
    start: Option<(u64, StartId)>,
}

impl Proposal {
    fn concrete_terms(&self, slots: Slots) -> ChannelTerms {
        let timing = self.terms;
        let policies = slots.in_order(&self.a, &self.b);
        let aliases = policies.map(|o| o.aliased);
        let parties = Side::ALL.map(|side| {
            PartyKeys::new(
                owner(side, self.same_owner),
                signer(side, self.same_owner, aliases),
                policies[side.index()]
                    .funds
                    .payout
                    .concrete(side, self.same_owner, aliases),
            )
        });
        ChannelTerms {
            parties: Parties::new(parties[0], parties[1]),
            horizon: kernel_height(timing.horizon),
            timing: ChannelTiming {
                admission: timing.admission,
                dispatch: timing.dispatch,
                delivery: timing.delivery,
                grace: timing.grace,
                response: timing.w,
                filing: timing.filing,
                evidence: timing.e,
            },
            side: Side::ALL.map(|side| {
                let t = policies[side.index()].terms;
                SideTerms {
                    cap: t.cap,
                    deposit: t.deposit,
                    job_price_max: t.job_price_max,
                    penalty: Penalty {
                        understate: t.penalty.understate,
                        violation: t.penalty.violation,
                        miss: t.penalty.miss,
                    },
                    route: PenaltyRoute {
                        award: t.award,
                        remainder: t.dest.concrete(side, self.same_owner, aliases),
                    },
                }
            }),
            fee_payer: slots.physical(self.b.fee_payer),
            private_policy_commitment: [1; 32],
        }
    }
}

impl Replay {
    fn new(p: &Proposal, height: u64, slots: Slots) -> Self {
        let terms = p.concrete_terms(slots);
        let timing = p.terms;
        let policies = slots.in_order(&p.a, &p.b);
        let aliases = policies.map(|o| o.aliased);
        let mut initial = BTreeMap::new();
        let ids = Side::ALL.map(|side| {
            let offer = policies[side.index()];
            let ids: Vec<_> = offer
                .funds
                .coins
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let id = coin_id(u8::try_from(1 + side.index() * 8 + i).unwrap());
                    // Replace the abstract flat open and rent on the fee payer's first coin.
                    let rent =
                        terms.horizon.get() + timing.w.max(timing.e) - kernel_height(height).get();
                    let extra = if i == 0 && offer.fee_payer {
                        KERNEL_OPEN_CHARGE + rent - MODEL_OPEN_AND_RENT
                    } else {
                        0
                    };
                    initial.insert(
                        id,
                        Coin::with_delegation(
                            if c.owned {
                                owner(side, p.same_owner)
                            } else {
                                key(99)
                            },
                            match c.delegation.concrete(side, p.same_owner, aliases) {
                                CoinDelegation::Plain(_) if !c.to_signer => CoinDelegation::Plain(
                                    signer(side.other(), p.same_owner, aliases),
                                ),
                                CoinDelegation::Scoped(_, d) if !c.to_signer => {
                                    CoinDelegation::Scoped(
                                        signer(side.other(), p.same_owner, aliases),
                                        d,
                                    )
                                }
                                d => d,
                            },
                            c.value + extra,
                        ),
                    );
                    id
                })
                .collect();
            list(&ids)
        });
        let mut store = MapStore::new();
        let mut batch = store.begin();
        for (&id, &coin) in &initial {
            batch.insert_coin(id, coin).unwrap();
        }
        batch.commit();
        let [left, right] = ids;
        let funding = Funding::new(left, right);
        let edge = Tx::edge_id_of(&funding, &Terms::channel(terms));
        Self {
            kernel: KernelState::new(store),
            slots,
            terms,
            edge,
            funding,
            initial,
            funding_auth: policies.map(|o| o.funds.auth),
            aliases,
            commitments: BTreeMap::new(),
            same_owner: p.same_owner,
            certificates: BTreeMap::new(),
            starts: BTreeMap::new(),
            agreements: BTreeMap::new(),
            jobs: BTreeMap::new(),
            results: BTreeMap::new(),
            start: None,
        }
    }

    fn start_id(&self, action: &ChannelAction, height: u64) -> StartId {
        // P2 commits the first action and the inclusion height. Use the public
        // wire encoding to derive the model's expected ID independently of the record.
        let hash = |domain: &[u8]| {
            let mut hash = hellas_xet::SingleChunkHasher::new();
            hash.update(domain);
            NETWORK.encode_to(&mut hash);
            self.edge.encode_to(&mut hash);
            self.terms().hash().encode_to(&mut hash);
            hash
        };
        let (tag, cause) = match action {
            ChannelAction::Start {
                opener,
                own,
                owed,
                validity,
                ..
            } => (
                u8::try_from(opener.index()).unwrap(),
                start_digest(
                    NETWORK,
                    self.edge,
                    self.terms().hash(),
                    *opener,
                    *own,
                    owed.as_ref().map(|s| &s.cert),
                    *validity,
                ),
            ),
            ChannelAction::Expire => (2, PayloadHash::default()),
            ChannelAction::Violate { against, evidence } => {
                let mut cause = hash(b"hellas.channel.violate.v1");
                against.encode_to(&mut cause);
                evidence.encode_to(&mut cause);
                (3, PayloadHash::from_bytes(cause.finalize().into_bytes()))
            }
            _ => unreachable!("first record requires a start, expiry or violation"),
        };
        let mut id = hash(b"hellas.channel.start-id.v1");
        tag.encode_to(&mut id);
        cause.encode_to(&mut id);
        height.encode_to(&mut id);
        StartId::from_bytes(id.finalize().into_bytes())
    }

    fn record(&self) -> Result<Option<ChannelRecord>, String> {
        let chunk = self
            .kernel
            .store()
            .registry_chunk(channel_record_slot(NETWORK, self.edge));
        parse_channel_record(chunk, self.edge).map_err(|e| format!("invalid channel record {e:?}"))
    }
    fn sign(&self, side: Side, auth: Authority, body: PayloadHash) -> PartyAuth {
        witness(self.terms.parties.get(side), auth, body)
    }
    fn terms(&self) -> Terms {
        Terms::channel(self.terms)
    }
    fn contest(&self, record: Option<&ChannelRecord>, height: u64) -> PayloadHash {
        contest_digest(
            NETWORK,
            self.edge,
            self.terms().hash(),
            record,
            BlockHeight::new(height),
            self.terms.timing.response,
        )
    }

    fn payouts(&self, m: &Model) -> Outputs {
        let parties = self.slots.in_order(&m.a, &m.b);
        let mut outputs = Vec::new();
        for side in Side::ALL {
            let x = parties[side.index()];
            if x.paid > 0 {
                outputs.push(Payout::with_delegation(
                    self.terms.parties.get(side).owner(),
                    x.payout.concrete(side, self.same_owner, self.aliases),
                    x.paid,
                ));
            }
        }
        for side in Side::ALL {
            let bill = &parties[side.index()].bill;
            if bill.remainder > 0 {
                outputs.push(
                    bill.dest
                        .concrete(side, self.same_owner, self.aliases)
                        .unwrap()
                        .payout(bill.remainder),
                );
            }
        }
        list(&outputs)
    }
}

impl Replay {
    fn certificate(&mut self, payer: Side, n: u64) {
        let cert = LaneCert {
            edge: self.edge,
            terms_hash: self.terms().hash(),
            payer,
            cumulative: n,
        };
        let auth = self.sign(payer, Authority::Signer, cert.digest(NETWORK));
        self.certificates
            .insert((payer, n), SignedLane { cert, auth });
    }

    fn sign_start(&mut self, side: Side, statement: Statement) {
        let validity = statement.validity();
        let owed = (statement.owed > 0)
            .then(|| self.certificates[&(side.other(), statement.owed)].clone());
        let body = start_digest(
            NETWORK,
            self.edge,
            self.terms().hash(),
            side,
            statement.own,
            owed.as_ref().map(|s| &s.cert),
            validity,
        );
        let auth = self.sign(side, statement.auth.authority(), body);
        self.starts.insert(
            side,
            ChannelAction::Start {
                opener: side,
                own: statement.own,
                owed,
                validity,
                auth,
            },
        );
    }

    fn sign_agreement(
        &mut self,
        side: Side,
        statement: Statement,
        height: u64,
    ) -> Result<(), String> {
        let record = self.record()?;
        let contest = self.contest(record.as_ref(), height);
        let lanes = if side == Side::A {
            [statement.own, statement.owed]
        } else {
            [statement.owed, statement.own]
        };
        let validity = statement.validity();
        let body = agreed_digest(
            NETWORK,
            self.edge,
            self.terms().hash(),
            contest,
            lanes,
            validity,
        );
        let auth = PartyAuth::new(
            statement.auth.authority(),
            statement
                .auth
                .raw(side, self.terms.parties.get(side), body)
                .into(),
        );
        self.agreements.insert(
            side,
            Agreement {
                record,
                height,
                contest,
                lanes,
                validity,
                auth,
            },
        );
        Ok(())
    }

    fn authorize(
        &mut self,
        worker: Side,
        id: u64,
        price: u64,
        anchor: u64,
        wa: Consent,
        pa: Consent,
    ) {
        let channel = if id < 2 {
            hellas_kernel::channel_id(NETWORK, self.edge, self.terms().hash())
        } else {
            hellas_kernel::channel_id(NETWORK, EdgeId::from_bytes([0xf1; 32]), self.terms().hash())
        };
        let job = work_authorization(channel, worker, id % 2, BlockHeight::new(anchor), price);
        let body = PayloadHash::from_bytes(job.work_id(NETWORK, channel).into_bytes());
        let signatures = Side::ALL.map(|side| {
            (if side == worker { wa } else { pa }).raw(side, self.terms.parties.get(side), body)
        });
        self.jobs.insert((worker, id), (job, signatures));
    }

    fn sign_result(&mut self, side: Side, id: u64, body: u64) {
        let (job, _) = self.jobs[&(side, id)];
        let channel = job.channel_id;
        let mut result = work_result(
            &job,
            job.work_id(NETWORK, channel),
            u8::try_from(body).unwrap(),
            WorkResultOutcome::Finished,
        );
        if body == 2 {
            result.transcript_content.bytes = job.max_transcript_bytes + 1;
        }
        let digest = PayloadHash::from_bytes(result.digest(NETWORK, channel).into_bytes());
        self.results.insert(
            (side, id, body),
            SignedWorkResult {
                result,
                signature: Sig::placeholder(self.terms.parties.get(side).signer(), digest),
            },
        );
    }

    fn answer(&self, side: Side, answer: Answer, msg: &Message) -> ChannelAction {
        let start_id = self
            .start
            .filter(|(height, _)| *height == answer.start_id)
            .map_or_else(|| StartId::from_bytes([0xf2; 32]), |(_, id)| id);
        let signing_side = if answer.signer_is_mover {
            side
        } else {
            side.other()
        };
        let authority = if answer.owner {
            Authority::Owner
        } else {
            Authority::Signer
        };
        let th = self.terms().hash();
        match msg {
            Message::Raise(_) => {
                let payer = if answer.payer_is_other {
                    side.other()
                } else {
                    side
                };
                let cert = self
                    .certificates
                    .get(&(payer, answer.amount))
                    .cloned()
                    .unwrap_or_else(|| {
                        let cert = LaneCert {
                            edge: self.edge,
                            terms_hash: th,
                            payer,
                            cumulative: answer.amount,
                        };
                        SignedLane {
                            cert,
                            auth: PartyAuth::signer(Sig::default()),
                        }
                    });
                let body = raise_digest(NETWORK, self.edge, th, start_id, side, &cert.cert);
                ChannelAction::Raise {
                    start_id,
                    side,
                    cert,
                    auth: self.sign(signing_side, authority, body),
                }
            }
            Message::Concede(_) => {
                let body = concede_digest(NETWORK, self.edge, th, start_id, side);
                ChannelAction::Concede {
                    start_id,
                    side,
                    auth: self.sign(signing_side, authority, body),
                }
            }
            Message::Exit(_) => {
                let body = exit_digest(NETWORK, self.edge, th, start_id, side);
                ChannelAction::Exit {
                    start_id,
                    side,
                    auth: self.sign(signing_side, authority, body),
                }
            }
            _ => unreachable!("answer variant"),
        }
    }

    fn close(
        &self,
        submitter: Side,
        post: &State,
        pre: &Model,
        msg: &Message,
    ) -> Result<Tx, String> {
        let record = self.record()?;
        let terms = self.terms();
        let (proof, lanes, auth, payout_record, payout_height) = match msg {
            Message::Agreed => {
                let [a, b] = Side::ALL.map(|s| &self.agreements[&s]);
                let auth = [a.auth.clone(), b.auth.clone()];
                let authority = auth.each_ref().map(PartyAuth::authority);
                let stated = &self.agreements[&submitter];
                (
                    Proof::Agreed {
                        terms,
                        contest: stated.contest,
                        lanes: stated.lanes,
                        validity: stated.validity,
                        auth,
                    },
                    stated.lanes,
                    Some(authority),
                    stated.record,
                    stated.height,
                )
            }
            Message::Contested(commitment) => {
                let contest = *self
                    .commitments
                    .get(commitment)
                    .ok_or("contest commitment was never observed")?;
                (
                    Proof::Contested { terms, contest },
                    record.as_ref().map_or([0, 0], |r| r.lanes),
                    None,
                    record,
                    pre.height,
                )
            }
            _ => unreachable!("close variant"),
        };
        let outputs = if post.refusal.is_empty() {
            self.payouts(&post.s)
        } else {
            // A refused close has no model outputs. Supply a value-balanced candidate
            // to reach the authenticated-commitment or maturity check under test.
            let values = self.kernel.store().edge(self.edge).unwrap().values();
            settle(
                &self.terms,
                values,
                payout_record.as_ref(),
                kernel_height(payout_height),
                lanes,
                auth,
            )
            .map_err(|e| format!("could not construct candidate payouts: {e:?}"))?
        };
        Ok(Tx::close(self.edge, proof, outputs))
    }

    fn check_observation(&self, side_b: bool, height: u64, post: &Model) -> Result<(), String> {
        let record = self.record()?.ok_or("no finalized contest to observe")?;
        let observer = if side_b { &post.b } else { &post.a };
        if record.start_height > kernel_height(height).get()
            || post.height != height
            || !observer.observed
        {
            return Err("contest observation at the wrong finalized height".into());
        }
        Ok(())
    }

    fn transaction(
        &mut self,
        event: &Event,
        pre: &Model,
        post: &State,
    ) -> Result<Option<Tx>, String> {
        let side = self.slots.physical(event.side_b);
        let action = match &event.msg {
            Message::Mine(n) => {
                assert_eq!(pre.height + n, post.s.height);
                return Ok(None);
            }
            Message::Certify { n } => {
                self.certificate(side, *n);
                return Ok(None);
            }
            Message::Persist(n) => {
                assert!(self.certificates.contains_key(&(side.other(), *n)));
                return Ok(None);
            }
            Message::Observe => {
                self.check_observation(event.side_b, pre.height, &post.s)?;
                return Ok(None);
            }
            Message::SignStart(i) => {
                self.sign_start(side, *i);
                return Ok(None);
            }
            Message::SignAgreed(i) => {
                self.sign_agreement(side, *i, pre.height)?;
                return Ok(None);
            }
            Message::Authorize {
                id,
                price,
                anchor,
                worker,
                payer,
            } => {
                self.authorize(side, *id, *price, *anchor, *worker, *payer);
                return Ok(None);
            }
            Message::SignResult { id, body } => {
                self.sign_result(side, *id, *body);
                return Ok(None);
            }
            Message::OpenEdge(_) => {
                let terms = self.terms();
                let body = Tx::open_hash(NETWORK, &self.funding, &terms);
                let [a, b] = Side::ALL.map(|side| {
                    let auth = *side.get(&self.funding_auth);
                    PartyAuth::new(
                        auth.authority(),
                        auth.raw(side, self.terms.parties.get(side), body).into(),
                    )
                });
                return Ok(Some(Tx::open(self.funding.clone(), terms, a, b)));
            }
            Message::SubmitStart => self.starts[&side].clone(),
            Message::Expire => ChannelAction::Expire,
            Message::Concede(a) | Message::Raise(a) | Message::Exit(a) => {
                self.answer(side, *a, &event.msg)
            }
            Message::Violate {
                own_job,
                id,
                equivocation,
            } => {
                let worker = if *own_job { side } else { side.other() };
                let (authorization, signatures) = self.jobs[&(worker, *id)];
                let available = |body| self.results.get(&(worker, *id, body)).copied();
                let first = available(if *equivocation { 0 } else { 2 })
                    .or_else(|| available(0))
                    .or_else(|| available(1))
                    .ok_or("no result supplied")?;
                let kind = if *equivocation {
                    WorkViolationKind::Equivocation(available(1).unwrap_or(first))
                } else {
                    WorkViolationKind::TermsViolation
                };
                ChannelAction::Violate {
                    against: side,
                    evidence: WorkViolation {
                        authorization,
                        signatures,
                        first,
                        kind,
                    },
                }
            }
            Message::Agreed | Message::Contested(_) => {
                return Ok(Some(self.close(side, post, pre, &event.msg)?));
            }
        };
        Ok(Some(Tx::Move {
            action: Move {
                edge: self.edge,
                terms: self.terms(),
                action,
            },
        }))
    }
}
/// Translate only the returned error. Store faults and unrelated operations have
/// no channel-model counterpart and cannot satisfy a model refusal.
const fn model_reason(error: ApplyError) -> Option<&'static str> {
    use ApplyError as E;
    use InvalidMoveReason as M;
    use InvalidProofReason as P;
    Some(match error {
        E::InvalidOpen { .. } | E::MissingCoin { .. } | E::DuplicateInput { .. } => {
            "invalid terms or funding"
        }
        E::EdgeExists { .. } => "already opened",
        E::MissingEdge { .. } => "edge not live",
        E::InvalidMove { reason, .. } => match reason {
            M::AlreadySlashed => "already slashed",
            M::UncoveredJob => "uncovered job",
            M::InvalidViolation => "invalid evidence",
            M::BadSignature => "bad signature",
            M::DeadlineOverflow => "deadline overflow",
            M::HorizonNotReached => "expiry unavailable",
            M::RecordExists => "contest already started",
            M::StartIdMismatch | M::NoRecord => "wrong turn",
            M::AlreadyExited => "already exited",
            M::TurnClosed => "turn ended",
            M::OutsideValidityWindow => "outside validity",
            M::CertificateNotIncreasing
            | M::ClaimOverCap
            | M::CertificateOverCapacity
            | M::CertificateNotBound
            | M::BadCertificateSignature => "invalid lane certificate",
            M::TermsMismatch | M::NotAChannel | M::InvalidRecord { .. } => return None,
        },
        E::InvalidProof { reason, .. } => match reason {
            P::ContestMismatch => "contest mismatch",
            P::ContestImmature | P::NoRecord => "contest not mature",
            P::OutsideValidityWindow | P::LaneOutOfRange | P::BadSignature => "agreement mismatch",
            P::InvalidViolation
            | P::TermsMismatch
            | P::ProofExpired
            | P::TimeoutNotReached
            | P::PayoutMismatch
            | P::PayoutNotCommitted
            | P::InvalidRecord { .. }
            | P::PayoutOverCapacity => return None,
        },
        E::InvalidClose { .. }
        | E::InvalidReshape { .. }
        | E::OutputExists { .. }
        | E::MissingRegistryChunk { .. }
        | E::CoinChanged { .. }
        | E::EdgeChanged { .. }
        | E::RegistryChunkChanged { .. }
        | E::CoinInsertRejected { .. }
        | E::EdgeInsertRejected { .. }
        | E::RegistryChunkInsertRejected { .. } => return None,
    })
}

fn compare<T: PartialEq + std::fmt::Debug + ?Sized>(
    what: &str,
    actual: &T,
    expected: &T,
) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{what}: expected {expected:?}, got {actual:?}"))
    }
}

macro_rules! equal {
    ($label:expr,$actual:expr,$expected:expr $(,)?) => {
        compare($label, &$actual, &$expected)
    };
}

fn check_refusal(msg: &Message, refusal: &str, error: Option<ApplyError>) -> Result<(), String> {
    if matches!(msg, Message::OpenEdge(proposal) if proposal.terms.w == 1)
        && !matches!(
            error,
            Some(ApplyError::InvalidOpen {
                reason: hellas_kernel::InvalidOpenReason::ChannelTiming,
                ..
            })
        )
    {
        return Err(format!(
            "one-block response window: expected ChannelTiming, got {error:?}"
        ));
    }
    equal!(
        "rejection reason",
        error.and_then(model_reason),
        Some(refusal)
    )
}

impl Replay {
    fn expected_record(&self, model: &Model) -> Result<ChannelRecord, String> {
        let parties = self.slots.in_order(&model.a, &model.b);
        let (kind, claim) = match model.kind {
            Kind::SignedStart => {
                let opener = if model.a.opener {
                    self.slots.first
                } else {
                    self.slots.first.other()
                };
                (StartKind::By(opener), parties[opener.index()].claim)
            }
            Kind::Expiry => (StartKind::Expiry, 0),
            Kind::Evidence => (StartKind::Evidence, 0),
            Kind::Absent => return Err("record before first contest".into()),
        };
        let (_, start_id) = self.start.ok_or("missing start binding")?;
        Ok(ChannelRecord {
            edge: self.edge,
            start_id,
            start_height: model.t0,
            kind,
            claim,
            lanes: parties.map(|x| x.lane),
            spoke: parties.map(|x| x.opener || matches!(x.how, Turn::Conceded | Turn::Responded)),
            slashed: parties.map(|x| x.slashed),
            exit: parties.map(|x| x.exited),
        })
    }
    fn check_state(&self, state: &State) -> Result<(), String> {
        let model = &state.s;
        let store = self.kernel.store();
        let record = self.record()?;
        let live_record = model.life == Life::Live && model.kind != Kind::Absent;
        equal!(
            "registry size",
            store.registry_chunk_count(),
            usize::from(live_record),
        )?;
        equal!("record present", record.is_some(), live_record)?;
        if let Some(r) = record {
            let want = self.expected_record(model)?;
            equal!("channel record", r, want)?;
            equal!(
                "canonical registry bytes",
                store.registry_chunk(channel_record_slot(NETWORK, self.edge)),
                want.to_chunk(),
            )?;
        }
        equal!(
            "edge count",
            store.edge_count(),
            usize::from(model.life == Life::Live),
        )?;
        let coins: BTreeMap<_, _> = store.coins().collect();
        let locked = match model.life {
            Life::Unopened => {
                equal!("unspent funding", &coins, &self.initial)?;
                equal!(
                    "unopened ledger",
                    (state.accounts.total, state.accounts.fees),
                    (0, 0),
                )?;
                return Ok(());
            }
            Life::Live => {
                let e = store.edge(self.edge).ok_or("missing live edge")?;
                equal!("live coins", coins.len(), 0)?;
                equal!("party identities", e.parties(), self.terms.parties)?;
                equal!("terms hash", e.terms(), self.terms().hash())?;
                equal!("reserve", e.reserve(), 4)?;
                equal!("open-time fee schedule", e.close_fees(), FEES)?;
                e.value() + e.reserve()
            }
            Life::Closed => {
                let outputs = self.payouts(model);
                let expected: BTreeMap<_, _> = outputs
                    .iter()
                    .enumerate()
                    .map(|(i, p)| (p.id(self.edge, i), p.coin()))
                    .collect();
                equal!("issued coins", &coins, &expected)?;
                coins.values().map(|c| c.value()).sum()
            }
        };
        let total: u64 = self.initial.values().map(|c| c.value()).sum();
        equal!("total funding", total, state.accounts.total)?;
        equal!("fees burned", total - locked, state.accounts.fees)
    }

    fn step(&mut self, pre: &Model, post: &State) -> Result<(), String> {
        let Input::Apply(event) = &post.input else {
            return Err("genesis repeated".into());
        };
        let digest = self.contest(self.record()?.as_ref(), pre.height);
        self.commitments.insert(pre.commitment(), digest);
        let prior = self.kernel.store().clone();
        let Some(tx) = self.transaction(event, pre, post)? else {
            equal!(
                "off-chain action changed kernel store",
                self.kernel.store(),
                &prior,
            )?;
            equal!("off-chain action refused", post.refusal.as_str(), "")?;
            return self.check_state(post);
        };
        let c = Context::with_fees(
            NETWORK,
            kernel_height(pre.height),
            BlockHash::from_bytes([0; 32]),
            FEES,
        );
        let result = self.kernel.apply(c, &FAKE_VERIFIER, &tx);
        if !post.refusal.is_empty() {
            check_refusal(&event.msg, &post.refusal, result.err())?;
            equal!(
                "rejected transaction changed kernel store",
                self.kernel.store(),
                &prior,
            )?;
            return self.check_state(post);
        }
        let outcome = result.map_err(|e| format!("kernel refused accepted transaction: {e:?}"))?;
        let slot = channel_record_slot(NETWORK, self.edge);
        let (announced, changes) = match &tx {
            Tx::Open { .. } => {
                let ids: Vec<_> = self
                    .funding
                    .get(Side::A)
                    .iter()
                    .chain(self.funding.get(Side::B).iter())
                    .copied()
                    .collect();
                (
                    Some(EventKind::EdgeOpened {
                        inputs: list(&ids),
                        output: self.edge,
                    }),
                    vec![],
                )
            }
            Tx::Move { action } => {
                if pre.kind == Kind::Absent {
                    self.start = Some((post.s.t0, self.start_id(&action.action, post.s.t0)));
                }
                (
                    None,
                    vec![RegistryMutation::write(
                        slot,
                        self.expected_record(&post.s)?.to_chunk().unwrap(),
                    )],
                )
            }
            Tx::Close { .. } => {
                let outputs = self.payouts(&post.s);
                (
                    Some(EventKind::EdgeClosed {
                        input: self.edge,
                        outputs: Tx::close_output_ids(self.edge, &outputs),
                    }),
                    if pre.kind == Kind::Absent {
                        vec![]
                    } else {
                        vec![RegistryMutation::delete(slot)]
                    },
                )
            }
            Tx::Owner(_) => unreachable!("unmodeled transaction"),
        };
        equal!(
            "public event",
            outcome.public_event().map(hellas_kernel::Event::kind),
            announced.as_ref(),
        )?;
        equal!(
            "registry changes",
            outcome.registry().as_slice(),
            changes.as_slice(),
        )?;
        self.check_state(post)
    }
}

pub(super) fn replay(trace: &itf::Trace<State>) -> Result<(), String> {
    let initial = &trace.states.first().ok_or("empty trace")?.value;
    assert!(matches!(initial.input, Input::Genesis));
    let Input::Apply(Event {
        msg: Message::OpenEdge(p),
        ..
    }) = &trace.states.get(1).ok_or("missing open")?.value.input
    else {
        return Err("channel trace must supply funding inputs".into());
    };
    for first in Side::ALL {
        let mut run = Replay::new(p, initial.s.height, Slots { first });
        run.check_state(initial)?;
        for (index, pair) in trace.states.windows(2).enumerate() {
            run.step(&pair[0].value.s, &pair[1].value)
                .map_err(|e| format!("model A mapped to {first:?}, step {}: {e}", index + 1))?;
        }
    }
    Ok(())
}
