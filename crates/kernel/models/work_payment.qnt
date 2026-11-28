// Payment, stake, and lease lifecycles. Signatures are represented by
// domain-bound signing actions. Bytes, key encodings, and fee calculation
// belong to the implementation. Monetary units and clock deltas are small.
module work_payment {
  import lease_scope.* from "./lease_scope"
  type Life = Unopened | Live | Closed
  type BondLife = BondUnopened | BondLive | Slashed | Recovered
  type Role = Client | Provider | Stranger
  type Sink = ClientSink | ProviderSink | OtherSink
  type Result = Finished | OtherFinish | Failed | Nonconforming
  type ProofKind = Equivocation | TermsViolation | ReservedCatena
  type SignedResult = { channel: int, workId: int, body: Result }
  type Witness = { channel: int, workId: int, kind: ProofKind, first: SignedResult, second: SignedResult }
  type Route = { clientAward: int, awardTo: Sink, remainder: int, remainderTo: Sink }
  type Margins = { admission: int, dispatch: int, delivery: int, oracleGrace: int }
  type Terms = { window: int, horizon: int, bonded: bool, evidenceMargin: int, margins: Margins }
  type Deadlines = { anchor: int, acceptance: int, dispatch: int, terminal: int, payment: int }
  type Job = { deadlines: Deadlines, results: Set[Result] }
  type Contest = {
    starts: int, responses: int, opener: Role, startId: int, startTime: int, deadline: int,
    claim: int, scalar: int, answer: int, knownAtResponse: Set[int], omissionProved: bool
  }
  type Payment = {
    life: Life, terms: Terms, contest: Contest, certificates: Set[int],
    jobs: int -> Job,
    clientCoins: int, providerCoins: int, paidScalar: int, paidPenalty: int, fees: int
  }
  type LeaseAuthority = DirectOwner | Delegate
  type Acquisition = { height: int, authority: LeaseAuthority }
  type Bond = {
    life: BondLife, lease: int, coveredChannel: int, horizon: int, cutoff: int, route: Route, locked: int, providerCoins: int,
    clientAwardCoins: int, awardOwner: Sink, remainderCoins: int, remainderOwner: Sink,
    fees: int, dispositions: int, proof: Witness, scope: Scope, acquisition: Acquisition
  }
  type Frame = NoFrame | StakeDisposition(int -> Payment) | PaymentClose(Bond)
  type State = {
    height: int, time: int, honest: bool, payments: int -> Payment, bond: Bond,
    fundingScope: Scope,
    previousScalar: int -> int, frame: Frame
  }

  var s: State

  pure val Channels = Set(1, 2)
  pure val Windows = Set(2, 3)
  pure val Results = Set(Finished, OtherFinish, Failed, Nonconforming)
  pure val FreezeAmounts = Set(0, 1, 2, 3, 4)
  pure val ClaimAmounts = Set(0, 1, 2)
  pure val Funding = 5
  pure val Stake = 5
  pure val StakeFee = 1
  pure val JobPrice = Stake - StakeFee
  pure val AdequateScope = Scoped({ maxPrice: JobPrice, expiry: 8 })
  pure val WideScope = Scoped({ maxPrice: JobPrice + 1, expiry: 9 })
  pure val ShortScope = Scoped({ maxPrice: JobPrice, expiry: 7 })
  pure val ExpiredScope = Scoped({ maxPrice: JobPrice, expiry: 1 })
  pure val LowScope = Scoped({ maxPrice: JobPrice - 1, expiry: 8 })
  pure val Scopes = Set(Plain, AdequateScope, WideScope, ShortScope, ExpiredScope, LowScope)
  pure val Omission = 2
  pure val FreezeFee = 1
  pure val AdjudicateFee = 0
  pure val Capacity = Funding - FreezeFee - Omission
  pure val Nonces = Set(1, 2)
  pure val Horizons = Set(6, 7)
  pure val EvidenceMargins = Set(1, 2)
  pure val ShortMargins = { admission: 1, dispatch: 1, delivery: 1, oracleGrace: 1 }
  pure val LongMargins = { admission: 2, dispatch: 1, delivery: 1, oracleGrace: 1 }
  pure val BlockMargins = Set(
    ShortMargins, LongMargins, { ...ShortMargins, dispatch: 2 },
    { ...ShortMargins, delivery: 2 }, { ...ShortMargins, oracleGrace: 2 }
  )
  // The pair (channel, work slot) abstracts the channel-bound canonical work ID.
  // Each payment indexes its jobs by the work slot.

  pure def filingCutoff(terms: Terms): int = terms.horizon + terms.evidenceMargin
  pure def signed(id: int, workId: int, body: Result): SignedResult =
    { channel: id, workId: workId, body: body }

  pure val NoResult = signed(0, 0, Finished)
  pure val NoWitness = { channel: 0, workId: 0, kind: ReservedCatena, first: NoResult, second: NoResult }
  pure val ClientRoute = { clientAward: 1, awardTo: ClientSink, remainder: 3, remainderTo: ClientSink }
  pure val ProviderRoute = { clientAward: 2, awardTo: OtherSink, remainder: 2, remainderTo: ProviderSink }
  pure val OtherRoute = { clientAward: 3, awardTo: ClientSink, remainder: 1, remainderTo: OtherSink }
  pure val EmptyContest = {
    starts: 0, responses: 0, opener: Stranger, startId: 0, startTime: 0, deadline: 0,
    claim: 0, scalar: 0, answer: 0, knownAtResponse: Set(), omissionProved: false
  }
  pure val EmptyJob = {
    deadlines: { anchor: 0, acceptance: 0, dispatch: 0, terminal: 0, payment: 0 },
    results: Set(),
  }
  pure val EmptyPayment = {
    life: Unopened, terms: { window: 0, horizon: 0, bonded: false, evidenceMargin: 0, margins: ShortMargins },
    contest: EmptyContest, certificates: Set(), jobs: Nonces.mapBy(_ => EmptyJob),
    clientCoins: Funding, providerCoins: 0, paidScalar: 0, paidPenalty: 0, fees: 0
  }
  // The lease is one slot. Zero is empty; a nonzero value names its payment.
  pure val EmptyBond = {
    life: BondUnopened, lease: 0, coveredChannel: 0, horizon: 0, cutoff: 0, route: OtherRoute, locked: 0, providerCoins: Stake,
    clientAwardCoins: 0, awardOwner: ClientSink, remainderCoins: 0, remainderOwner: OtherSink,
    fees: 0, dispositions: 0, proof: NoWitness, scope: Plain, acquisition: { height: 0, authority: DirectOwner }
  }

  action initialize(honest: bool): bool = s' = {
    height: 1, time: 0, honest: honest,
    payments: Channels.mapBy(_ => EmptyPayment), bond: EmptyBond,
    fundingScope: Plain, previousScalar: Channels.mapBy(_ => 0), frame: NoFrame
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

  // The bond owner's reshape installs or changes the funding scope. Only the
  // owner signs a reshape, so the model has no other way to change it.
  action delegateFunding(scope: Scope): bool = all {
    s.bond.life == BondUnopened,
    s' = { ...s, fundingScope: scope, frame: NoFrame },
  }

  action openScopedBond(route: Route, horizon: int, scope: Scope): bool = all {
    s.bond.life == BondUnopened,
    Horizons.contains(horizon) and s.height < horizon,
    validRoute(route),
    coversScope(s.fundingScope, scope),
    s' = { ...s, frame: NoFrame, bond: {
      ...s.bond, life: BondLive, horizon: horizon, route: route, locked: Stake, providerCoins: 0, scope: scope
    } },
  }

  action openBond(route: Route, horizon: int): bool =
    openScopedBond(route, horizon, Plain)

  pure def termsFor(bonded: bool, window: int, horizon: int, evidenceMargin: int, margins: Margins): Terms = {
    window: window, horizon: horizon, bonded: bonded,
    evidenceMargin: if (bonded) evidenceMargin else 0, margins: margins,
  }

  pure def deadlinesAt(anchor: int, terms: Terms): Deadlines = {
    val acceptance = anchor + terms.margins.admission
    val dispatch = acceptance + terms.margins.dispatch
    val terminal = dispatch + terms.margins.delivery
    { anchor: anchor, acceptance: acceptance, dispatch: dispatch, terminal: terminal,
      payment: terminal + terms.margins.oracleGrace }
  }

  def canOpen(id: int, terms: Terms): bool = all {
    s.payments.get(id).life == Unopened,
    Windows.contains(terms.window),
    Horizons.contains(terms.horizon),
    BlockMargins.contains(terms.margins),
    deadlinesAt(s.height, terms).payment < terms.horizon,
    if (terms.bonded)
      s.bond.life == BondLive and s.bond.lease == 0 and terms.horizon == s.bond.horizon
        and EvidenceMargins.contains(terms.evidenceMargin)
    else terms.evidenceMargin == 0,
  }

  def canOpenByDelegate(id: int, terms: Terms): bool = all {
    canOpen(id, terms),
    terms.bonded,
    permitsLease(s.bond.scope, JobPrice, s.height, filingCutoff(terms)),
  }

  action openAuthorizedPayment(id: int, terms: Terms, authority: LeaseAuthority): bool = all {
    match authority {
      | DirectOwner => canOpen(id, terms)
      | Delegate => canOpenByDelegate(id, terms)
    },
    s' = {
      ...s, frame: NoFrame,
      payments: s.payments.set(id, {
        ...EmptyPayment, life: Live, terms: terms, clientCoins: 0
      }),
      bond: if (terms.bonded) {
        ...s.bond, lease: id, coveredChannel: id, cutoff: filingCutoff(terms),
        acquisition: { height: s.height, authority: authority },
      } else s.bond,
    },
  }

  action openPayment(id: int, terms: Terms): bool =
    openAuthorizedPayment(id, terms, DirectOwner)

  pure def setPayment(state: State, id: int, payment: Payment): State =
    {
      ...state, frame: NoFrame,
      payments: state.payments.set(id, payment),
      previousScalar: state.previousScalar.set(id, state.payments.get(id).contest.scalar)
    }

  action authorizeJob(id: int, nonce: int): bool = {
    val p = s.payments.get(id)
    val deadlines = deadlinesAt(s.height, p.terms)
    all {
      p.life == Live,
      p.contest.starts == 0,
      p.jobs.get(nonce).deadlines.anchor == 0,
      deadlines.payment < p.terms.horizon,
      implies(p.terms.bonded, s.bond.life == BondLive and s.bond.lease == id),
      s' = setPayment(s, id, { ...p, jobs: p.jobs.set(nonce, { ...EmptyJob, deadlines: deadlines }) }),
    }
  }

  pure def conforms(result: Result): bool = result == Finished or result == OtherFinish or result == Failed

  action signResult(id: int, nonce: int, result: Result): bool = {
    val p = s.payments.get(id)
    val record = p.jobs.get(nonce)
    all {
      record.deadlines.anchor > 0,
      not(record.results.contains(result)),
      implies(s.honest, conforms(result) and record.results.size() == 0),
      s' = setPayment(s, id, { ...p, jobs: p.jobs.set(nonce, {
        ...record, results: record.results.union(Set(result))
      }) }),
    }
  }

  // Observing a durable certificate does not issue a new signature. The
  // certificate can become known after the contest has begun.
  action certify(id: int, amount: int): bool = {
    val p = s.payments.get(id)
    all {
      p.life == Live,
      Nonces.exists(job => {
        val results = p.jobs.get(job).results
        results.contains(Finished) or results.contains(OtherFinish)
      }),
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
        ...EmptyContest, starts: p.contest.starts + 1, responses: p.contest.responses,
        opener: opener, startId: id * 10 + s.height, startTime: s.time,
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
        ...c, responses: c.responses + 1, scalar: amount, answer: amount,
        knownAtResponse: p.certificates, omissionProved: c.opener == Client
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
      s' = { ...settled(s, id, earned, freezePenalty(s.payments.get(id), earned), FreezeFee),
        frame: PaymentClose(s.bond) },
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
    s' = { ...adjudicated(s, id), frame: PaymentClose(s.bond) },
  }

  pure def actuallySigned(state: State, result: SignedResult): bool =
    state.payments.get(result.channel).jobs.get(result.workId).results.contains(result.body)

  pure def validWitness(state: State, witness: Witness): bool = {
    val p = state.payments.get(witness.channel)
    all {
      p.terms.bonded,
      state.bond.coveredChannel == witness.channel,
      witness.first.channel == witness.channel and witness.first.workId == witness.workId,
      actuallySigned(state, witness.first),
      match witness.kind {
        | Equivocation => all {
          witness.second.channel == witness.channel and witness.second.workId == witness.first.workId,
          actuallySigned(state, witness.second),
          witness.first.body != witness.second.body,
        }
        | TermsViolation => witness.second == NoResult and not(conforms(witness.first.body))
        | ReservedCatena => false
      },
    }
  }

  pure def slashable(state: State, witness: Witness): bool = all {
    state.bond.life == BondLive and state.bond.lease == witness.channel,
    state.height < state.bond.cutoff,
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
    s' = { ...slashed(s, witness), frame: StakeDisposition(s.payments) },
  }

  def canRecover: bool =
    s.bond.life == BondLive and (s.bond.lease == 0 or s.height >= s.bond.cutoff)

  action recover = all {
    canRecover,
    s' = { ...s, frame: StakeDisposition(s.payments), bond: {
      ...s.bond, life: Recovered, lease: 0, locked: 0, providerCoins: Stake - StakeFee,
      fees: StakeFee, dispositions: s.bond.dispositions + 1
    } },
  }

  action tick(delta: int): bool =
    s' = { ...s, frame: NoFrame, height: s.height + 1, time: s.time + delta }

  action step = any {
    nondet scope = Scopes.oneOf()
    delegateFunding(scope),
    nondet route = Set(ClientRoute, ProviderRoute, OtherRoute).oneOf()
    nondet horizon = Horizons.oneOf()
    nondet scope = Scopes.oneOf()
    openScopedBond(route, horizon, scope),
    nondet id = Channels.oneOf()
    nondet bonded = Set(false, true).oneOf()
    nondet window = Windows.oneOf()
    nondet horizon = Horizons.oneOf()
    nondet evidenceMargin = EvidenceMargins.oneOf()
    nondet margins = BlockMargins.oneOf()
    nondet authority = Set(DirectOwner, Delegate).oneOf()
    openAuthorizedPayment(id, termsFor(bonded, window, horizon, evidenceMargin, margins), authority),
    nondet id = Channels.oneOf()
    nondet nonce = Nonces.oneOf()
    authorizeJob(id, nonce),
    nondet id = Channels.oneOf()
    nondet nonce = Nonces.oneOf()
    nondet result = Results.oneOf()
    signResult(id, nonce, result),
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
    nondet firstChannel = Channels.oneOf()
    nondet secondChannel = Channels.oneOf()
    nondet firstNonce = Nonces.oneOf()
    nondet secondNonce = Nonces.oneOf()
    nondet authorizedNonce = Nonces.oneOf()
    val witness = {
      channel: id, workId: authorizedNonce, kind: kind, first: signed(firstChannel, firstNonce, first),
      second: if (kind == Equivocation) signed(secondChannel, secondNonce, second)
        else NoResult
    }
    violate(witness, s.bond.route),
    recover,
    nondet delta = Set(0, 1, 2).oneOf()
    tick(delta),
  }

  pure def valueConservedIn(state: State): bool = all {
    Channels.forall(id => {
      val p = state.payments.get(id)
      val locked = if (p.life == Live) Funding else 0
      p.clientCoins >= 0 and p.providerCoins >= 0
        and p.clientCoins + p.providerCoins + p.fees + locked == Funding
    }),
    state.bond.providerCoins + state.bond.clientAwardCoins + state.bond.remainderCoins
      + state.bond.locked + state.bond.fees == Stake,
    implies(state.bond.life == Slashed, all {
      state.bond.clientAwardCoins == state.bond.route.clientAward,
      state.bond.awardOwner == state.bond.route.awardTo,
      state.bond.remainderCoins == state.bond.route.remainder,
      state.bond.remainderOwner == state.bond.route.remainderTo,
    }),
  }

  val valueConserved = valueConservedIn(s)

  pure def leaseExclusiveIn(state: State): bool = all {
    Channels.filter(id => state.payments.get(id).terms.bonded).size() <= 1,
    Channels.forall(id => state.payments.get(id).terms.bonded == (state.bond.coveredChannel == id)),
    state.bond.lease == (if (state.bond.life == BondLive) state.bond.coveredChannel else 0),
  }

  val leaseExclusive = leaseExclusiveIn(s)

  // The acquisition record survives close and stake disposition. Once created,
  // a lease keeps its evidence cutoff even when the scope lapses.
  pure def leaseAuthorizedIn(state: State): bool =
    all {
      coversScope(state.fundingScope, state.bond.scope),
      Channels.forall(id => implies(state.bond.coveredChannel == id, {
        val acquisition = state.bond.acquisition
        val terms = state.payments.get(id).terms
        all {
          acquisition.height <= state.height,
          state.bond.cutoff == filingCutoff(terms),
          match acquisition.authority {
            | DirectOwner => true
            | Delegate => permitsLease(state.bond.scope, JobPrice, acquisition.height, state.bond.cutoff)
          },
        }
      })),
    }

  val leaseAuthorized = leaseAuthorizedIn(s)

  pure def stakeConsumedOnceIn(state: State): bool =
    state.bond.dispositions == (if (state.bond.life == Slashed or state.bond.life == Recovered) 1 else 0)

  val stakeConsumedOnce = stakeConsumedOnceIn(s)

  val slashHasProof = if (s.bond.life == Slashed) validWitness(s, s.bond.proof) else true

  val honestNeverSlashed = implies(s.honest, s.bond.life != Slashed)

  val unbondedCannotBeSlashed = if (s.bond.life == Slashed) {
    s.payments.get(s.bond.proof.channel).terms.bonded
  } else true

  pure def oneContestAndResponseIn(state: State): bool = Channels.forall(id => {
    val c = state.payments.get(id).contest
    0 <= c.responses and c.responses <= c.starts and c.starts <= 1
  })

  val oneContestAndResponse = oneContestAndResponseIn(s)

  pure def scalarMonotoneIn(state: State): bool = Channels.forall(id => {
    val c = state.payments.get(id).contest
    c.scalar >= state.previousScalar.get(id) and c.scalar >= c.claim and c.scalar >= c.answer
  })

  val scalarMonotone = scalarMonotoneIn(s)

  val preservesAnsweredEarnings = Channels.forall(id => {
    val p = s.payments.get(id)
    all {
      implies(p.life == Closed, p.paidScalar >= p.contest.answer),
      implies(s.honest and p.contest.responses == 1,
        p.contest.knownAtResponse.forall(amount => p.contest.answer >= amount)),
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

  val committedWindow = Channels.forall(id => {
    val p = s.payments.get(id)
    val c = p.contest
    implies(c.starts > 0, c.deadline == c.startTime + p.terms.window)
  })

  val committedJobTiming = Channels.forall(id => {
    val p = s.payments.get(id)
    val terms = p.terms
    all {
      implies(p.life != Unopened, all {
        BlockMargins.contains(terms.margins),
        Horizons.contains(terms.horizon),
        if (terms.bonded)
          terms.horizon == s.bond.horizon and EvidenceMargins.contains(terms.evidenceMargin)
            and s.bond.cutoff == terms.horizon + terms.evidenceMargin
        else terms.evidenceMargin == 0,
      }),
      Nonces.forall(job => {
        val d = p.jobs.get(job).deadlines
        implies(d.anchor > 0, all {
          d.acceptance == d.anchor + terms.margins.admission,
          d.dispatch == d.acceptance + terms.margins.dispatch,
          d.terminal == d.dispatch + terms.margins.delivery,
          d.payment == d.terminal + terms.margins.oracleGrace,
          d.acceptance < d.terminal and d.terminal < d.payment and d.payment < terms.horizon,
        })
      }),
    }
  })

  val stakeDispositionPreservesPayments = match s.frame {
    | StakeDisposition(payments) => s.payments == payments
    | _ => true
  }

  val paymentClosePreservesBond = match s.frame {
    | PaymentClose(bond) => s.bond == bond
    | _ => true
  }

  pure val DoubleResult = {
    channel: 1, workId: 1, kind: Equivocation, first: signed(1, 1, Finished), second: signed(1, 1, OtherFinish)
  }
  pure val BadTerms = {
    channel: 1, workId: 1, kind: TermsViolation, first: signed(1, 1, Nonconforming), second: NoResult
  }

  run timedResponseTest =
    initialize(true)
      .then(openPayment(1, termsFor(false, 3, 6, 2, ShortMargins)))
      .then(authorizeJob(1, 1))
      .then(signResult(1, 1, Finished))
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
      .then(openPayment(1, termsFor(false, 2, 6, 2, ShortMargins)))
      .then(authorizeJob(1, 1))
      .then(signResult(1, 1, Finished))
      .then(certify(1, 2))
      .then(start(1, Provider, 0))
      .then(tick(2))
      .expect(not(canRespond(1, Provider, 11, 2))
        and not(canStart(1, Client, 0)))
      .then(adjudicate(1, s.payments.get(1).contest))
      .expect(s.payments.get(1).paidScalar == 0 and s.payments.get(1).paidPenalty == 0)

  run freezeProvesUnderstatementTest =
    initialize(true)
      .then(openPayment(1, termsFor(false, 2, 6, 2, ShortMargins)))
      .then(start(1, Client, 0))
      .expect(not(canFreeze(1, true, false, 2)))
      .then(freeze(1, true, true, 2))
      .expect(s.payments.get(1).paidPenalty == Omission and omissionByUnderstater)

  run unbondedHasNoSlashPathTest =
    initialize(false)
      .then(openPayment(1, termsFor(false, 2, 6, 2, ShortMargins)))
      .then(authorizeJob(1, 1))
      .then(signResult(1, 1, Finished))
      .then(signResult(1, 1, OtherFinish))
      .expect(not(slashable(s, DoubleResult)) and s.bond.lease == 0 and leaseExclusive)
      .then(freeze(1, true, true, 4))
      .expect(s.payments.get(1).providerCoins == 4 and valueConserved)

  run equivocationThenPaymentTest =
    initialize(false)
      .then(openBond(ProviderRoute, 6))
      .then(openPayment(1, termsFor(true, 2, 6, 2, ShortMargins)))
      .expect(not(canOpen(2, termsFor(true, 2, 6, 2, ShortMargins))))
      .then(authorizeJob(1, 1))
      .then(signResult(1, 1, Finished))
      .expect(not(slashable(s, { ...DoubleResult, second: signed(1, 1, Finished) }))
        and not(slashable(s, { ...DoubleResult, kind: ReservedCatena })))
      .then(signResult(1, 1, OtherFinish))
      .expect(not(slashable(s, { ...DoubleResult, second: signed(1, 2, OtherFinish) }))
        and not(slashable(s, { ...DoubleResult, second: signed(2, 1, OtherFinish) }))
        and not(canViolate(DoubleResult, { ...ProviderRoute, awardTo: ProviderSink }))
        and not(canViolate(DoubleResult, { ...ProviderRoute, remainderTo: ClientSink })))
      .then(certify(1, 2))
      .then(start(1, Client, 0))
      .then(respond(1, Provider, 11, 2))
      .expect(slashable(s, DoubleResult) and adjudicable(s, 1))
      .then(violate(DoubleResult, ProviderRoute))
      .expect(not(slashable(s, DoubleResult)) and not(canRecover)
        and s.bond.lease == 0 and s.bond.remainderOwner == ProviderSink
        and s.bond.awardOwner == OtherSink and stakeDispositionPreservesPayments)
      .then(adjudicate(1, s.payments.get(1).contest))
      .expect(slashHasProof and stakeConsumedOnce and s.payments.get(1).providerCoins == 4
        and valueConserved and paymentClosePreservesBond)

  run differentJobsAreNotEquivocationTest =
    initialize(true)
      .then(openBond(OtherRoute, 6))
      .then(openPayment(1, termsFor(true, 2, 6, 2, ShortMargins)))
      .then(openPayment(2, termsFor(false, 2, 6, 2, ShortMargins)))
      .then(authorizeJob(1, 1))
      .then(authorizeJob(1, 2))
      .then(authorizeJob(2, 1))
      .then(signResult(1, 1, Finished))
      .then(signResult(1, 2, OtherFinish))
      .then(signResult(2, 1, OtherFinish))
      .expect({
        val otherJob = signed(1, 2, OtherFinish)
        val otherChannel = signed(2, 1, OtherFinish)
        all {
          actuallySigned(s, otherJob) and actuallySigned(s, otherChannel),
          not(slashable(s, { ...DoubleResult, second: otherJob })),
          not(slashable(s, { ...DoubleResult, second: otherChannel })),
        }
      })

  run paymentThenTermsViolationTest =
    initialize(false)
      .then(openBond(ClientRoute, 6))
      .then(openPayment(1, termsFor(true, 3, 6, 2, ShortMargins)))
      .then(authorizeJob(1, 1))
      .then(signResult(1, 1, Nonconforming))
      .then(freeze(1, true, true, 0))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .expect(s.height == filingCutoff(s.payments.get(1).terms) - 1 and not(canRecover))
      .then(violate(BadTerms, ClientRoute))
      .expect(slashHasProof and s.bond.clientAwardCoins == 1
        and s.bond.remainderOwner == ClientSink and valueConserved)

  run recoveryWithLivePaymentTest =
    initialize(false)
      .then(openBond(OtherRoute, 6))
      .then(openPayment(1, termsFor(true, 2, 6, 2, ShortMargins)))
      .then(authorizeJob(1, 1))
      .then(signResult(1, 1, Nonconforming))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .then(tick(0))
      .expect(slashable(s, BadTerms) and not(canRecover))
      .then(tick(0))
      .expect(s.height == filingCutoff(s.payments.get(1).terms) and not(slashable(s, BadTerms)))
      .then(recover)
      .expect(s.payments.get(1).life == Live and s.bond.providerCoins == Stake - StakeFee
        and s.bond.lease == 0 and stakeConsumedOnce and valueConserved and stakeDispositionPreservesPayments)
  run lateCertificateAfterResponseTest =
    initialize(true)
      .then(openPayment(1, termsFor(false, 3, 7, 2, LongMargins)))
      .then(authorizeJob(1, 1))
      .expect(committedJobTiming and s.payments.get(1).jobs.get(1).deadlines.payment == 6)
      .then(signResult(1, 1, Finished))
      .then(certify(1, 1))
      .then(start(1, Client, 0))
      .then(respond(1, Provider, 11, 1))
      .then(certify(1, 2))
      .expect(s.time < s.payments.get(1).contest.deadline
        and not(canRespond(1, Provider, 11, 2)))
      .then(adjudicate(1, s.payments.get(1).contest))
      .expect(preservesAnsweredEarnings and s.payments.get(1).paidScalar == 1)

}
