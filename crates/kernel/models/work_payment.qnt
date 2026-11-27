// Payment, stake, and lease lifecycles. Signatures are represented by
// domain-bound signing actions. Bytes, key encodings, and fee calculation
// belong to the implementation. Monetary units and clock deltas are small.
module work_payment {
  type Life = Unopened | Live | Closed
  type BondLife = BondUnopened | BondLive | Slashed | Recovered
  type Role = Client | Provider | Stranger
  type Sink = ClientSink | ProviderSink | OtherSink
  type Result = Finished | OtherFinish | Failed | WrongRequest | WrongRoute | WrongContract | Oversize
  type ProofKind = Equivocation | TermsViolation | ReservedCatena
  type SignedResult = { channel: int, workId: int, body: Result }
  type Witness = { channel: int, kind: ProofKind, first: SignedResult, second: SignedResult }
  type Route = { clientAward: int, awardTo: Sink, remainder: int, remainderTo: Sink }
  type Terms = { window: int, horizon: int, bonded: bool }
  type Contest = {
    starts: int, responses: int, opener: Role, startId: int, deadline: int,
    claim: int, scalar: int, answer: int, omissionProved: bool
  }
  type Payment = {
    life: Life, terms: Terms, contest: Contest, certificates: Set[int],
    workId: int, results: Set[Result],
    clientCoins: int, providerCoins: int, paidScalar: int, paidPenalty: int, fees: int
  }
  type Bond = {
    life: BondLife, lease: int, coveredChannel: int, route: Route, locked: int, providerCoins: int,
    clientAwardCoins: int, awardOwner: Sink, remainderCoins: int, remainderOwner: Sink,
    fees: int, dispositions: int, proof: Witness
  }
  type State = {
    height: int, time: int, honest: bool, payments: int -> Payment, bond: Bond,
    previousScalar: int -> int, slashCommuted: bool
  }

  var s: State

  pure val Channels = Set(1, 2)
  pure val Windows = Set(2, 3)
  pure val Results = Set(Finished, OtherFinish, Failed, WrongRequest, WrongRoute, WrongContract, Oversize)
  pure val FreezeAmounts = Set(0, 1, 2, 3, 4)
  pure val ClaimAmounts = Set(0, 1, 2)
  pure val Funding = 5
  pure val Stake = 5
  pure val StakeFee = 1
  pure val Omission = 2
  pure val FreezeFee = 1
  pure val AdjudicateFee = 0
  pure val Capacity = Funding - FreezeFee - Omission
  pure val BondHorizon = 4
  pure val UnbondedHorizon = 5
  pure val EvidenceMargin = 2
  pure val FilingCutoff = BondHorizon + EvidenceMargin
  pure val JobSpan = 2
  pure def signed(id: int, workId: int, body: Result): SignedResult =
    { channel: id, workId: workId, body: body }

  pure val NoResult = signed(0, 0, Finished)
  pure val NoWitness = { channel: 0, kind: ReservedCatena, first: NoResult, second: NoResult }
  pure val ClientRoute = { clientAward: 1, awardTo: ClientSink, remainder: 3, remainderTo: ClientSink }
  pure val ProviderRoute = { clientAward: 2, awardTo: OtherSink, remainder: 2, remainderTo: ProviderSink }
  pure val OtherRoute = { clientAward: 3, awardTo: ClientSink, remainder: 1, remainderTo: OtherSink }
  pure val EmptyContest = {
    starts: 0, responses: 0, opener: Stranger, startId: 0, deadline: 0,
    claim: 0, scalar: 0, answer: 0, omissionProved: false
  }
  pure val EmptyPayment = {
    life: Unopened, terms: { window: 0, horizon: 0, bonded: false },
    contest: EmptyContest, certificates: Set(), workId: 0, results: Set(),
    clientCoins: Funding, providerCoins: 0, paidScalar: 0, paidPenalty: 0, fees: 0
  }
  pure val EmptyBond = {
    life: BondUnopened, lease: 0, coveredChannel: 0, route: OtherRoute, locked: 0, providerCoins: Stake,
    clientAwardCoins: 0, awardOwner: ClientSink, remainderCoins: 0, remainderOwner: OtherSink,
    fees: 0, dispositions: 0, proof: NoWitness
  }

  action initialize(honest: bool): bool = s' = {
    height: 1, time: 0, honest: honest,
    payments: Channels.mapBy(_ => EmptyPayment), bond: EmptyBond,
    previousScalar: Channels.mapBy(_ => 0), slashCommuted: true
  }

  action init = {
    nondet honest = Set(false, true).oneOf()
    initialize(honest)
  }

  pure def validRoute(route: Route): bool = all {
    route.clientAward >= 0,
    route.remainder >= 0,
    route.clientAward + route.remainder == Stake - StakeFee,
  }

  action openBond(route: Route): bool = all {
    s.bond.life == BondUnopened,
    s.height < BondHorizon,
    validRoute(route),
    s' = { ...s, bond: {
      ...s.bond, life: BondLive, route: route, locked: Stake, providerCoins: 0
    } },
  }

  pure def termsFor(bonded: bool, window: int): Terms = {
    window: window, horizon: if (bonded) BondHorizon else UnbondedHorizon, bonded: bonded
  }

  def canOpen(id: int, terms: Terms): bool = all {
    s.payments.get(id).life == Unopened,
    Windows.contains(terms.window),
    s.height + JobSpan < terms.horizon,
    implies(terms.bonded, s.bond.life == BondLive and s.bond.lease == 0),
  }

  action openPayment(id: int, bonded: bool, window: int): bool = {
    val terms = termsFor(bonded, window)
    all {
      canOpen(id, terms),
      s' = {
        ...s,
        payments: s.payments.set(id, {
          ...EmptyPayment, life: Live, terms: terms, clientCoins: 0
        }),
        bond: if (bonded) { ...s.bond, lease: id, coveredChannel: id } else s.bond,
      },
    }
  }

  pure def setPayment(state: State, id: int, payment: Payment): State =
    {
      ...state, payments: state.payments.set(id, payment),
      previousScalar: state.previousScalar.set(id, state.payments.get(id).contest.scalar)
    }

  action authorizeJob(id: int, nonce: int): bool = {
    val p = s.payments.get(id)
    all {
      p.life == Live,
      p.contest.starts == 0,
      p.workId == 0,
      s.height + JobSpan < p.terms.horizon,
      implies(p.terms.bonded, s.bond.life == BondLive and s.bond.lease == id),
      // One co-signed, covered job per channel in this finite universe.
      s' = setPayment(s, id, { ...p, workId: id * 10 + nonce }),
    }
  }

  pure def conforms(result: Result): bool = result == Finished or result == OtherFinish or result == Failed

  action signResult(id: int, result: Result): bool = {
    val p = s.payments.get(id)
    all {
      p.workId != 0,
      not(p.results.contains(result)),
      implies(s.honest, conforms(result) and p.results.size() == 0),
      s' = setPayment(s, id, { ...p, results: p.results.union(Set(result)) }),
    }
  }

  // Certificate knowledge is bounded independently of the proof-result
  // alphabet. An accepted certificate increases only the off-chain floor.
  action certify(id: int, amount: int): bool = {
    val p = s.payments.get(id)
    all {
      p.life == Live,
      p.contest.starts == 0,
      p.workId != 0,
      p.results.contains(Finished) or p.results.contains(OtherFinish),
      amount > 0 and amount <= Capacity,
      p.certificates.forall(old => old < amount),
      s' = setPayment(s, id, { ...p, certificates: p.certificates.union(Set(amount)) }),
    }
  }

  def canStart(id: int, opener: Role, amount: int): bool = {
    val p = s.payments.get(id)
    all {
      p.life == Live,
      p.contest.starts == 0,
      opener != Stranger,
      amount == 0 or p.certificates.contains(amount),
    }
  }

  action start(id: int, opener: Role, amount: int): bool = {
    val p = s.payments.get(id)
    all {
      canStart(id, opener, amount),
      s' = setPayment(s, id, { ...p, contest: {
        ...EmptyContest, starts: 1, opener: opener, startId: id * 10 + s.height,
        deadline: s.time + p.terms.window,
        claim: amount, scalar: amount
      } }),
    }
  }

  def canRespond(id: int, asRole: Role, startId: int, amount: int): bool = {
    val p = s.payments.get(id)
    val c = p.contest
    all {
      p.life == Live,
      c.starts == 1 and c.responses == 0,
      asRole == Provider and startId == c.startId,
      s.time < c.deadline,
      amount > c.scalar,
      p.certificates.contains(amount),
      implies(s.honest, p.certificates.forall(certified => amount >= certified)),
    }
  }

  action respond(id: int, asRole: Role, startId: int, amount: int): bool = {
    val p = s.payments.get(id)
    val c = p.contest
    all {
      canRespond(id, asRole, startId, amount),
      s' = setPayment(s, id, { ...p, contest: {
        ...c, responses: 1, scalar: amount, answer: amount, omissionProved: c.opener == Client
      } }),
    }
  }

  pure def freezePenalty(p: Payment, earned: int): bool =
    p.contest.opener == Client and earned > p.contest.claim

  pure def freezeAllowed(state: State, id: int, earned: int): bool = {
    val p = state.payments.get(id)
    all {
      p.life == Live,
      earned >= p.contest.scalar,
      earned + (if (freezePenalty(p, earned)) Omission else 0) <= Funding - FreezeFee,
      // An honest provider only co-signs a freeze covering durable earnings.
      implies(state.honest, p.certificates.forall(amount => earned >= amount)),
    }
  }

  def canFreeze(id: int, clientSigned: bool, providerSigned: bool, earned: int): bool =
    clientSigned and providerSigned and freezeAllowed(s, id, earned)

  pure def settled(state: State, id: int, earned: int, penalty: bool, fee: int): State = {
    val p = state.payments.get(id)
    val penalized = if (penalty) Omission else 0
    setPayment(state, id, {
      ...p, life: Closed, fees: fee,
      providerCoins: earned + penalized, clientCoins: Funding - fee - earned - penalized,
      paidScalar: earned, paidPenalty: penalized,
      contest: { ...p.contest, scalar: earned, omissionProved: penalty },
    })
  }

  action freeze(id: int, clientSigned: bool, providerSigned: bool, earned: int): bool =
    all {
      canFreeze(id, clientSigned, providerSigned, earned),
      s' = settled(s, id, earned, freezePenalty(s.payments.get(id), earned), FreezeFee),
    }

  pure def adjudicable(state: State, id: int): bool = {
    val p = state.payments.get(id)
    all {
      p.life == Live,
      p.contest.starts == 1,
      p.contest.responses == 1 or state.time >= p.contest.deadline,
    }
  }

  pure def adjudicated(state: State, id: int): State = {
    val c = state.payments.get(id).contest
    settled(state, id, c.scalar, c.omissionProved, AdjudicateFee)
  }

  def canAdjudicate(id: int, expected: Contest): bool =
    adjudicable(s, id) and s.payments.get(id).contest == expected

  action adjudicate(id: int, expected: Contest): bool = all {
    canAdjudicate(id, expected),
    s' = adjudicated(s, id),
  }

  pure def validWitness(state: State, witness: Witness): bool = {
    val p = state.payments.get(witness.channel)
    all {
      p.terms.bonded and p.workId != 0,
      state.bond.coveredChannel == witness.channel,
      witness.first.channel == witness.channel and witness.first.workId == p.workId,
      p.results.contains(witness.first.body),
      match witness.kind {
        | Equivocation => all {
          witness.second.channel == witness.channel and witness.second.workId == p.workId,
          p.results.contains(witness.second.body),
          witness.first.body != witness.second.body,
        }
        | TermsViolation => witness.second == NoResult and not(conforms(witness.first.body))
        | ReservedCatena => false
      },
    }
  }

  pure def slashable(state: State, witness: Witness): bool = all {
    state.bond.life == BondLive and state.bond.lease == witness.channel,
    state.height < FilingCutoff,
    validWitness(state, witness),
  }

  pure def slashed(state: State, witness: Witness): State = {
    val b = state.bond
    { ...state, bond: {
      ...b, life: Slashed, lease: 0, locked: 0,
      clientAwardCoins: b.route.clientAward, awardOwner: b.route.awardTo,
      remainderCoins: b.route.remainder, remainderOwner: b.route.remainderTo,
      fees: StakeFee, dispositions: b.dispositions + 1, proof: witness
    } }
  }

  def canViolate(witness: Witness, outputs: Route): bool =
    slashable(s, witness) and outputs == s.bond.route

  action violate(witness: Witness, outputs: Route): bool = all {
    canViolate(witness, outputs),
    s' = { ...slashed(s, witness), slashCommuted: commutes(s, witness) },
  }

  def canRecover: bool =
    s.bond.life == BondLive and (s.bond.lease == 0 or s.height >= FilingCutoff)

  action recover = all {
    canRecover,
    s' = { ...s, bond: {
      ...s.bond, life: Recovered, lease: 0, locked: 0, providerCoins: Stake - StakeFee,
      fees: StakeFee, dispositions: s.bond.dispositions + 1
    } },
  }

  action tick(delta: int): bool =
    s' = { ...s, height: s.height + 1, time: s.time + delta }

  action step = any {
    nondet route = Set(ClientRoute, ProviderRoute, OtherRoute).oneOf()
    openBond(route),
    nondet id = Channels.oneOf()
    nondet bonded = Set(false, true).oneOf()
    nondet window = Windows.oneOf()
    openPayment(id, bonded, window),
    nondet id = Channels.oneOf()
    authorizeJob(id, 1),
    nondet id = Channels.oneOf()
    nondet result = Results.oneOf()
    signResult(id, result),
    nondet id = Channels.oneOf()
    nondet amount = ClaimAmounts.oneOf()
    certify(id, amount),
    nondet id = Channels.oneOf()
    nondet role = Set(Client, Provider, Stranger).oneOf()
    nondet amount = ClaimAmounts.oneOf()
    start(id, role, amount),
    nondet id = Channels.oneOf()
    nondet role = Set(Provider, Stranger).oneOf()
    nondet amount = ClaimAmounts.oneOf()
    nondet correctStart = Set(false, true).oneOf()
    val startId = if (correctStart) s.payments.get(id).contest.startId else 0
    respond(id, role, startId, amount),
    nondet id = Channels.oneOf()
    nondet clientSigned = Set(false, true).oneOf()
    nondet providerSigned = Set(false, true).oneOf()
    nondet earned = FreezeAmounts.oneOf()
    freeze(id, clientSigned, providerSigned, earned),
    nondet id = Channels.oneOf()
    adjudicate(id, s.payments.get(id).contest),
    nondet id = Channels.oneOf()
    nondet kind = Set(Equivocation, TermsViolation, ReservedCatena).oneOf()
    nondet first = Results.oneOf()
    nondet second = Results.oneOf()
    val workId = s.payments.get(id).workId
    val witness = {
      channel: id, kind: kind, first: signed(id, workId, first),
      second: if (kind == TermsViolation) NoResult else signed(id, workId, second)
    }
    violate(witness, s.bond.route),
    recover,
    nondet delta = Set(0, 1, 2).oneOf()
    tick(delta),
  }

  val valueConserved = all {
    Channels.forall(id => {
      val p = s.payments.get(id)
      val locked = if (p.life == Live) Funding else 0
      p.clientCoins >= 0 and p.providerCoins >= 0
        and p.clientCoins + p.providerCoins + p.fees + locked == Funding
    }),
    s.bond.providerCoins + s.bond.clientAwardCoins + s.bond.remainderCoins
      + s.bond.locked + s.bond.fees == Stake,
    implies(s.bond.life == Slashed, all {
      s.bond.clientAwardCoins == s.bond.route.clientAward,
      s.bond.awardOwner == s.bond.route.awardTo,
      s.bond.remainderCoins == s.bond.route.remainder,
      s.bond.remainderOwner == s.bond.route.remainderTo,
    }),
  }

  val leaseExclusive = all {
    Channels.filter(id => s.payments.get(id).terms.bonded).size() <= 1,
    Channels.forall(id => s.payments.get(id).terms.bonded == (s.bond.coveredChannel == id)),
    s.bond.lease == (if (s.bond.life == BondLive) s.bond.coveredChannel else 0),
  }

  val stakeConsumedOnce =
    s.bond.dispositions == (if (s.bond.life == Slashed or s.bond.life == Recovered) 1 else 0)

  val slashHasProof = if (s.bond.life == Slashed) validWitness(s, s.bond.proof) else true

  val honestNeverSlashed = implies(s.honest, s.bond.life != Slashed)

  val unbondedCannotBeSlashed = if (s.bond.life == Slashed) {
    s.payments.get(s.bond.proof.channel).terms.bonded
  } else true

  val oneContestAndResponse = Channels.forall(id => {
    val c = s.payments.get(id).contest
    0 <= c.responses and c.responses <= c.starts and c.starts <= 1
  })

  val scalarMonotone = Channels.forall(id => {
    val c = s.payments.get(id).contest
    c.scalar >= s.previousScalar.get(id) and c.scalar >= c.claim and c.scalar >= c.answer
  })

  val preservesAnsweredEarnings = Channels.forall(id => {
    val p = s.payments.get(id)
    all {
      implies(p.life == Closed, p.paidScalar >= p.contest.answer),
      implies(s.honest and p.life == Closed and p.contest.responses == 1,
        p.certificates.forall(amount => p.paidScalar >= amount)),
    }
  })

  val omissionByUnderstater = Channels.forall(id => {
    val p = s.payments.get(id)
    val c = p.contest
    all {
      implies(c.omissionProved, c.opener == Client and c.scalar > c.claim),
      p.paidPenalty == (if (p.life == Closed and c.omissionProved) Omission else 0),
      implies(p.life == Closed, p.providerCoins == p.paidScalar + p.paidPenalty),
    }
  })

  // The violation action records the commutation check for the particular
  // valid witness it consumes. Every selectable witness is checked.
  val slashCommutesWithPayment = s.slashCommuted

  pure def commutes(state: State, witness: Witness): bool = {
    val id = witness.channel
    val p = state.payments.get(id)
    val slashFirst = slashed(state, witness)
    implies(slashable(state, witness), all {
      implies(adjudicable(state, id), all {
        adjudicable(slashFirst, id),
        slashable(adjudicated(state, id), witness),
        slashed(adjudicated(state, id), witness) == adjudicated(slashFirst, id),
      }),
      FreezeAmounts.forall(earned => implies(freezeAllowed(state, id, earned), {
        val penalty = freezePenalty(p, earned)
        val freezeFirst = settled(state, id, earned, penalty, FreezeFee)
        freezeAllowed(slashFirst, id, earned) and slashable(freezeFirst, witness)
          and slashed(freezeFirst, witness) == settled(slashFirst, id, earned, penalty, FreezeFee)
      })),
    })
  }

  pure val DoubleResult = {
    channel: 1, kind: Equivocation, first: signed(1, 11, Finished), second: signed(1, 11, OtherFinish)
  }
  pure val BadRoute = {
    channel: 1, kind: TermsViolation, first: signed(1, 11, WrongRoute), second: NoResult
  }

  run timedResponseTest =
    initialize(true)
      .then(openPayment(1, false, 3))
      .then(authorizeJob(1, 1))
      .then(signResult(1, Finished))
      .then(certify(1, 1))
      .then(certify(1, 2))
      .then(start(1, Client, 0))
      .then(tick(2))
      .expect(not(canRespond(1, Provider, 11, 1))
        and not(canRespond(1, Provider, 0, 2))
        and not(canRespond(1, Stranger, 11, 2))
        and not(adjudicable(s, 1)))
      .then(respond(1, Provider, 11, 2))
      .expect(not(canRespond(1, Provider, 11, 2))
        and not(canAdjudicate(1, { ...EmptyContest, starts: 1, startId: 11,
          opener: Client, deadline: 3 }))
        and not(canFreeze(1, true, true, 1)))
      .then(adjudicate(1, s.payments.get(1).contest))
      .expect(s.payments.get(1).providerCoins == 4 and preservesAnsweredEarnings
        and omissionByUnderstater and valueConserved)

  run expiryBoundaryTest =
    initialize(true)
      .then(openPayment(1, false, 2))
      .then(authorizeJob(1, 1))
      .then(signResult(1, Finished))
      .then(certify(1, 2))
      .then(start(1, Provider, 0))
      .then(tick(2))
      .expect(not(canRespond(1, Provider, 11, 2))
        and not(canStart(1, Client, 0)))
      .then(adjudicate(1, s.payments.get(1).contest))
      .expect(s.payments.get(1).paidScalar == 0 and s.payments.get(1).paidPenalty == 0)

  run freezeProvesUnderstatementTest =
    initialize(true)
      .then(openPayment(1, false, 2))
      .then(start(1, Client, 0))
      .expect(not(canFreeze(1, true, false, 2)))
      .then(freeze(1, true, true, 2))
      .expect(s.payments.get(1).paidPenalty == Omission and omissionByUnderstater)

  run unbondedHasNoSlashPathTest =
    initialize(false)
      .then(openPayment(1, false, 2))
      .then(authorizeJob(1, 1))
      .then(signResult(1, Finished))
      .then(signResult(1, OtherFinish))
      .expect(not(slashable(s, DoubleResult)) and s.bond.lease == 0 and leaseExclusive)
      .then(freeze(1, true, true, 4))
      .expect(s.payments.get(1).providerCoins == 4 and valueConserved)

  run equivocationThenPaymentTest =
    initialize(false)
      .then(openBond(ProviderRoute))
      .then(openPayment(1, true, 2))
      .expect(not(canOpen(2, termsFor(true, 2))))
      .then(authorizeJob(1, 1))
      .then(signResult(1, Finished))
      .expect(not(slashable(s, { ...DoubleResult, second: signed(1, 11, Finished) }))
        and not(slashable(s, { ...DoubleResult, kind: ReservedCatena })))
      .then(signResult(1, OtherFinish))
      .expect(not(slashable(s, { ...DoubleResult, second: signed(1, 12, OtherFinish) }))
        and not(slashable(s, { ...DoubleResult, second: signed(2, 21, OtherFinish) }))
        and not(canViolate(DoubleResult, { ...ProviderRoute, awardTo: ProviderSink }))
        and not(canViolate(DoubleResult, { ...ProviderRoute, remainderTo: ClientSink })))
      .then(certify(1, 2))
      .then(start(1, Client, 0))
      .then(respond(1, Provider, 11, 2))
      .expect(slashable(s, DoubleResult) and adjudicable(s, 1) and commutes(s, DoubleResult))
      .then(violate(DoubleResult, ProviderRoute))
      .expect(not(slashable(s, DoubleResult)) and not(canRecover)
        and s.bond.lease == 0 and s.bond.remainderOwner == ProviderSink
        and s.bond.awardOwner == OtherSink)
      .then(adjudicate(1, s.payments.get(1).contest))
      .expect(slashHasProof and stakeConsumedOnce and s.payments.get(1).providerCoins == 4
        and valueConserved and slashCommutesWithPayment)

  run paymentThenTermsViolationTest =
    initialize(false)
      .then(openBond(ClientRoute))
      .then(openPayment(1, true, 3))
      .then(authorizeJob(1, 1))
      .then(signResult(1, WrongRoute))
      .then(freeze(1, true, true, 0))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .expect(s.height == FilingCutoff - 1 and not(canRecover))
      .then(violate(BadRoute, ClientRoute))
      .expect(slashHasProof and s.bond.clientAwardCoins == 1
        and s.bond.remainderOwner == ClientSink and valueConserved)

  run recoveryWithLivePaymentTest =
    initialize(false)
      .then(openBond(OtherRoute))
      .then(openPayment(1, true, 2))
      .then(authorizeJob(1, 1))
      .then(signResult(1, WrongRoute))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .expect(slashable(s, BadRoute) and not(canRecover))
      .then(tick(0))
      .expect(s.height == FilingCutoff and not(slashable(s, BadRoute)))
      .then(recover)
      .expect(s.payments.get(1).life == Live and s.bond.providerCoins == Stake - StakeFee
        and s.bond.lease == 0 and stakeConsumedOnce and valueConserved)
}
