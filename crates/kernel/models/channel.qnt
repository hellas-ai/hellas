// One funded edge. Heights and values use a small checked word. Each side stores
// the jobs of its worker, keyed by (channel, nonce); the payer is the other side.
module channel {
  import deposit_scope. * from "./deposit_scope"
  import channel_settlement. * from "./channel_settlement"
  type Terms = { horizon: int, w: int, e: int, filing: int, admission: int, dispatch: int, delivery: int, grace: int }
  type Coin = {value: int, owned: bool, toSigner: bool, delegation: Scope}
  type Auth = {owner: bool, signedOwner: bool, ownSlot: bool, signed: bool}
  type Funding = {auth: Auth, coins: List[Coin], payout: Scope}
  type Offer = {terms: SideTerms, funds: Funding, feePayer: bool, aliased: bool}
  type Job = {present: bool, price: int, anchor: int, workerConsent: Auth, payerConsent: Auth, conforming: bool,
              results: Set[int], verified: bool, paid: bool}
  type Intent = {present: bool, own: int, owed: int, auth: Auth, fromHeight: int, through: int}
  type Consent = {present: bool, own: int, owed: int, auth: Auth, fromHeight: int, through: int, commitment: int}
  type How = NoTurn | Unresolved | Responded | Conceded | DefaultedAt | Waived
  type Side = {offer: Offer, honest: bool, jobs: int -> Job, signed: Set[int], inFlight: Set[int], durable: int, observed: bool,
    intent: Intent, consent: Consent, agreedKnown: int, frozenThrough: int, draining: bool,
    lane: int, previous: int, opener: bool, claim: int, how: How, previousHow: How, issued: int, deadline: int, resolvedAt: int,
    resolutions: int, submitted: int, slashed: bool, witness: int, equivocation: bool, exited: bool,
    outcome: Snapshot, bill: Bill, dispositions: int, payout: Scope, paid: int}
  type Kind = Absent | SignedStart | Expiry | Evidence
  type Life = Unopened | Live | Closed
  type State = {life: Life, height: int, openedAt: int, terms: Terms, sameOwner: bool, a: Side, b: Side,
    kind: Kind, starts: int, startId: int, t0: int, revision: int, fees: int, total: int, settlements: int, agreed: bool}
  type Answer = {startId: int, signerIsMover: bool, owner: bool, payerIsOther: bool, amount: int}
  type Message = OpenEdge({terms: Terms, a: Offer, b: Offer, sameOwner: bool}) | Mine(int)
    | Authorize({id: int, price: int, anchor: int, worker: Auth, payer: Auth}) | SignResult({id: int, body: int}) | VerifyResult(int)
    | Certify({n: int, id: int}) | Persist(int) | Observe | Drain
    | SignStart(Intent) | SubmitStart | Expire | Raise(Answer) | Concede(Answer) | Exit(Answer)
    | Violate({ownJob: bool, id: int, equivocation: bool}) | SignAgreed(Consent) | Agreed | Contested(int)
  type Event = {sideB: bool, msg: Message}
  type Result = Accepted(State) | Rejected(str)

  pure val openFee = 8 // fixed opening tariff prices a base charge and seven moves
  pure val rent = 1
  pure val agreedFee = 4
  pure val contestedFee = 2
  pure val reserve = max(agreedFee, contestedFee)
  pure val maxWord = 255
  pure val lifetime = 32 // scaled 1,000,000-block bound
  pure val times: Terms = {horizon: 10, w: 2, e: 5, filing: 1, admission: 1, dispatch: 1, delivery: 1, grace: 1}
  pure val staked: SideTerms = {cap: 2, deposit: 3, penalty: {understate: 1, violation: 2, miss: 1}, jobPriceMax: 2, award: 1, dest: Outside(0)}
  pure val uncovered: SideTerms = {...staked, deposit: 2, penalty: {understate: 2, violation: 2, miss: 2}}
  pure val permission: DepositScope = {maxDeposit: 3, maxAward: 2, remainder: Outside(0), maxJobPrice: 2, expiry: 18}
  pure val owner: Auth = {owner: true, signedOwner: true, ownSlot: true, signed: true}
  pure val node: Auth = {...owner, owner: false, signedOwner: false}
  pure def authentic(a: Auth): bool = a.signed and a.ownSlot and a.owner == a.signedOwner
  pure def jobConsent(a: Auth): bool = authentic(a) and not(a.owner)
  pure def span(t: Terms): int = t.admission + t.dispatch + t.delivery
  pure def rentUntil(t: Terms): int = t.horizon + max(t.w, t.e)
  pure def funded(t: SideTerms, fee: bool): int = locked(t) + (if (fee) openFee + rent + reserve else 0)
  pure def coin(value: int, d: Scope): Coin = {value: value, owned: true, toSigner: true, delegation: d}
  pure def offer(t: SideTerms, fee: bool): Offer = {
    val total = funded(t, fee)
    val sc = if (t.deposit == 0) Plain else Scoped(permission)
    val coins = if (total == 0) [] else if (total == 1) [coin(1, sc)] else [coin(total - 1, sc), coin(1, sc)]
    {terms: t, feePayer: fee, aliased: false, funds: {auth: node, coins: coins, payout: if (total == 0) NoDeleg else sc}}
  }
  pure val noIntent: Intent = {present: false, own: 0, owed: 0, auth: node, fromHeight: 0, through: 0}
  pure val noConsent: Consent = {present: false, own: 0, owed: 0, auth: node, fromHeight: 0, through: 0, commitment: 0}
  // Two channels, with the same nonce namespace on the two payer lanes.
  // IDs 0,1 are local; IDs 2,3 are foreign with nonce id-2.
  pure val ids = Set(0, 1, 2, 3)
  pure def local(id: int): bool = id == 0 or id == 1
  pure val noJob: Job = {present: false, price: 0, anchor: 0, workerConsent: node, payerConsent: node, conforming: false,
    results: Set(), verified: false, paid: false}
  pure def blank(h: bool): Side = {offer: offer(emptyTerms, false), honest: h, jobs: ids.mapBy(_ => noJob), signed: Set(), inFlight: Set(),
    durable: 0, observed: false, intent: noIntent, consent: noConsent, agreedKnown: 0, frozenThrough: -1, draining: false,
    lane: 0, previous: 0, opener: false, claim: 0, how: NoTurn, previousHow: NoTurn, issued: 0, deadline: 0, resolvedAt: 0, resolutions: 0,
    submitted: 0, slashed: false, witness: 0, equivocation: false, exited: false, outcome: noSnapshot, bill: noBill, dispositions: 0, payout: NoDeleg, paid: 0}
  pure def initial(a: bool, b: bool): State = {life: Unopened, height: 1, openedAt: 0, terms: times, sameOwner: false, a: blank(a), b: blank(b),
    kind: Absent, starts: 0, startId: 0, t0: 0, revision: 0, fees: 0, total: 0, settlements: 0, agreed: false}
  pure def swap(s: State): State = {...s, a: s.b, b: s.a}
  pure def swapEvent(e: Event): Event = {...e, sideB: not(e.sideB)}
  pure def swapResult(r: Result): Result = match r { | Accepted(n) => Accepted(swap(n)) | Rejected(why) => Rejected(why) }
  pure def timely(s: State, x: Side): bool = x.how == Unresolved and s.height < x.deadline
  pure def defaultDue(s: State, x: Side): bool = x.how == Unresolved and s.height >= x.deadline
  pure def commitment(s: State): int = 3 * s.revision + bit(defaultDue(s, s.a)) + bit(defaultDue(s, s.b))
  pure def inInterval(s: State, lo: int, hi: int): bool = lo >= 0 and lo <= s.height and s.height <= hi and hi - lo <= 64 and hi <= maxWord
  pure def frozen(s: State, x: Side): bool = x.opener or x.observed or s.height <= x.frozenThrough
  pure def scopeFits(t: Terms, x: SideTerms, sc: DepositScope): bool = x.deposit <= sc.maxDeposit and x.award <= sc.maxAward
    and x.dest == sc.remainder and x.jobPriceMax <= sc.maxJobPrice and rentUntil(t) <= sc.expiry
  pure def fundsOK(s: State, t: Terms, o: Offer): bool = {
    val f = o.funds
    val xs = f.coins
    val total = xs.foldl(0, (n, c) => n + c.value)
    val common = if (xs.length() == 0) NoDeleg else xs.nth(0).delegation
    authentic(f.auth) and total == funded(o.terms, o.feePayer) and xs.indices().forall(i => xs.nth(i).owned and xs.nth(i).value > 0)
      and (xs.length() == 0 implies f.payout == NoDeleg)
      and (f.auth.owner or all {
        xs.indices().forall(i => xs.nth(i).toSigner and xs.nth(i).delegation != NoDeleg and xs.nth(i).delegation == common),
        f.payout == NoDeleg or f.payout == common,
        o.terms.deposit > 0 implies (match common {
          | Scoped(sc) => s.height < sc.expiry and scopeFits(t, o.terms, sc)
          | _ => false
        }),
      })
  }
  pure def termsOK(x: SideTerms, y: SideTerms): bool = all {
    x.cap >= 0, x.deposit >= 0, x.jobPriceMax >= 0, x.jobPriceMax <= y.cap, x.award >= 0, x.award <= x.deposit,
    faults.forall(k => amount(x.penalty, k) >= 0 and amount(x.penalty, k) <= x.deposit),
    x.penalty.violation > 0 implies x.jobPriceMax > 0,
    x.deposit == 0 implies x.dest == EmptyDest,
    // The optional route can be empty only if no positive remainder is possible.
    x.penalty.violation + min(x.deposit - x.penalty.violation, max(x.penalty.understate, x.penalty.miss)) > x.award
      implies x.dest != EmptyDest,
  }
  pure def open(s: State, t: Terms, a: Offer, b: Offer, same: bool): Result = {
    val st = a.terms.penalty.violation + b.terms.penalty.violation > 0
    val total = funded(a.terms, a.feePayer) + funded(b.terms, b.feePayer)
    if (s.life != Unopened) Rejected("already opened")
    else if (not(all {fundsOK(s, t, a), fundsOK(s, t, b), termsOK(a.terms, b.terms), termsOK(b.terms, a.terms),
      a.feePayer != b.feePayer, total <= maxWord, a.terms.cap + b.terms.cap > 0, t.horizon > s.height,
      t.admission > 0, t.dispatch > 0, t.delivery > 0, t.grace > 0, span(t) + t.grace <= maxWord,
      t.w >= 2, t.filing >= 0, if (st) t.e >= span(t) + t.filing else t.e == 0 and t.filing == 0,
      rentUntil(t) <= s.height + lifetime, rentUntil(t) <= maxWord
    })) Rejected("invalid terms or funding")
    else Accepted({...s, life: Live, openedAt: s.height, terms: t, a: {...s.a, offer: a}, b: {...s.b, offer: b, honest: if (same) s.a.honest else s.b.honest},
      total: total, sameOwner: same, fees: openFee + rent})
  }
  pure def makeTurn(s: State, x: Side): Side = { ...x, how: Unresolved, issued: s.height, deadline: s.height + s.terms.w }
  pure def start(s: State, kind: Kind): State = {
    val signed = kind == SignedStart
    val i = s.a.intent
    val a = if (signed) { ...s.a, opener: true, lane: i.own, claim: i.own, exited: i.auth.owner, submitted: i.owed }
            else makeTurn(s, s.a)
    val b = makeTurn(s, s.b)
    { ...s, a: a, b: { ...b, lane: if (signed) i.owed else 0 }, starts: s.starts + 1,
      kind: kind, t0: s.height, startId: s.height, revision: 1 }
  }
  pure def clockFits(s: State): bool = s.height + s.terms.w.max(s.terms.e) <= maxWord
  pure def jobTerms(s: State, j: Job, x: Side): bool = j.anchor >= 0 and j.anchor <= s.height
    and j.anchor + span(s.terms) + s.terms.grace < s.terms.horizon and j.price > 0 and j.price <= x.offer.terms.jobPriceMax
  pure def beforeContest(s: State, j: Job): bool = j.anchor < (if (s.kind == Absent) s.height else s.t0)
  pure def validJob(s: State, id: int, j: Job, x: Side): bool = j.present and local(id) and jobConsent(j.workerConsent)
    and jobConsent(j.payerConsent) and jobTerms(s, j, x) and beforeContest(s,j)
  pure def badResult(j: Job, equiv: bool): bool = if (equiv) j.results.size() >= 2 else j.results.contains(2)
  pure def evidenceError(s: State, ownJob: bool, id: int, equiv: bool): str = {
    val j = if (ownJob) s.a.jobs.get(id) else s.b.jobs.get(id)
    if (s.a.slashed) "already slashed"
    else if (s.a.offer.terms.penalty.violation == 0 or not(ownJob) or not(jobTerms(s, j, s.a))
      or not(beforeContest(s,j))) "uncovered job"
    else if (not(j.present) or not(local(id))) "invalid evidence"
    else if (not(jobConsent(j.workerConsent)) or not(jobConsent(j.payerConsent))) "bad signature"
    else if (not(badResult(j, equiv))) "invalid evidence"
    else if (s.kind == Absent and not(clockFits(s))) "deadline overflow"
    else ""
  }
  pure def violate(s: State, ownJob: bool, id: int, equiv: bool): Result = {
    val error = evidenceError(s, ownJob, id, equiv)
    if (error != "") Rejected(error)
    else {
      val n = if (s.kind == Absent) start(s, Evidence) else s
      Accepted({...n, a: {...n.a, slashed: true, witness: id, equivocation: equiv}, revision: n.revision + 1})
    }
  }
  // Exit-bearing statements use the Owner label when both committed keys coincide.
  pure def statementClass(x: Side, ownerLabel: bool): bool = not(x.offer.aliased) or ownerLabel
  pure def answerError(s: State, m: Answer, raise: bool): str = {
    if (s.kind == Absent or m.startId != s.startId) "wrong turn"
    else if ((not(raise) and s.a.how != Unresolved) or s.height >= s.t0 + s.terms.w) "turn ended"
    else if (raise and (not(m.payerIsOther) or not(s.b.signed.contains(m.amount)) or m.amount <= s.b.lane
        or m.amount > s.b.offer.terms.cap)) "invalid lane certificate"
    else if (not(m.signerIsMover) or not(statementClass(s.a, m.owner))) "bad signature"
    else if (s.a.honest and (if (raise) m.amount != s.a.durable else s.a.durable > s.b.lane)) "watcher holds a higher certificate"
    else ""
  }
  pure def answer(s: State, m: Answer, raise: bool): Result = {
    val error = answerError(s, m, raise)
    if (error != "") Rejected(error)
    else {
      val first = s.a.how == Unresolved
      val mover = {...s.a, exited: s.a.exited or m.owner,
        submitted: if (raise) max(s.a.submitted, m.amount) else s.a.submitted}
      val resolved = if (first) {...mover, how: if (raise) Responded else Conceded,
        resolvedAt: s.height, resolutions: mover.resolutions + 1} else mover
      Accepted({...s, a: resolved, b: {...s.b, lane: if (raise) m.amount else s.b.lane}, revision: s.revision + 1})
    }
  }
  pure def snapshot(s: State, x: Side, n: int, agreed: bool): Snapshot = {height: s.height, unresolved: x.how == Unresolved, timelyResolution: Set(Responded, Conceded).contains(x.how) and x.resolvedAt < x.deadline, opener: x.opener, floor: x.lane, claim: x.claim, finalLane: n,
    slashed: x.slashed, defaulted: defaultDue(s, x), exit: x.exited or (agreed and x.consent.auth.owner)}
  pure def dispose(x: Side, o: Snapshot): Side = {
    val d = o.defaulted
    {...x, outcome: o, bill: charges(x.offer.terms, o), dispositions: x.dispositions + bit(o.slashed),
      how: if (d) DefaultedAt else if (x.how == Unresolved) Waived else x.how,
      resolvedAt: if (d) x.deadline else x.resolvedAt, resolutions: x.resolutions + bit(d),
      payout: if (o.exit) NoDeleg else x.offer.funds.payout}
  }
  pure def settle(s: State, fa: int, fb: int, agreed: bool): State = {
    val a = dispose(s.a, snapshot(s, s.a, fa, agreed))
    val b = dispose(s.b, snapshot(s, s.b, fb, agreed))
    val fee = if (agreed) agreedFee else contestedFee
    val pa = a.bill.keep + b.bill.debt + b.bill.toOther + (if (a.offer.feePayer) reserve - fee else 0)
    val pb = b.bill.keep + a.bill.debt + a.bill.toOther + (if (b.offer.feePayer) reserve - fee else 0)
    // Closed has no live record. The two outcome snapshots retain its facts.
    {...s, life: Closed, agreed: agreed, a: {...a, paid: pa}, b: {...b, paid: pb}, fees: s.fees + fee, settlements: s.settlements + 1}
  }
  pure def currentConsent(s: State, x: Side, y: Side): bool = {
    val c = x.consent
    c.present and authentic(c.auth) and c.commitment == commitment(s) and inInterval(s, c.fromHeight, c.through)
      and c.own >= x.lane and c.own <= x.offer.terms.cap and c.owed == y.consent.own
      and c.fromHeight == y.consent.fromHeight and c.through == y.consent.through
  }
  pure def canContest(s: State, c: int): bool = s.life == Live and s.kind != Absent and c == commitment(s)
    and s.height >= s.t0 + s.terms.e and s.height >= s.t0 + s.terms.w
  pure def drained(s: State): bool = ids.forall(id => {
    val j = s.b.jobs.get(id)
    not(local(id) and j.present and jobConsent(j.payerConsent) and jobConsent(j.workerConsent))
      or j.paid or s.height > j.anchor + span(s.terms) + s.terms.grace
  })
  pure def highest(x: Side): int = x.signed.fold(0, (n, v) => max(n, v))
  pure def ownerExit(s: State, a: Answer): Result =
    if (s.life != Live) Rejected("edge not live")
    else if (s.kind == Absent or a.startId != s.startId) Rejected("wrong turn")
    else if (s.a.exited) Rejected("already exited")
    else if (not(a.owner and a.signerIsMover)) Rejected("bad signature")
    else Accepted({ ...s, a: { ...s.a, exited: true }, revision: s.revision + 1 })
  pure def knownWorkId(m: Message): bool = match m {
    | Authorize(j) => ids.contains(j.id)
    | SignResult(r) => ids.contains(r.id)
    | VerifyResult(id) => ids.contains(id)
    | Certify(c) => c.id == -1 or ids.contains(c.id)
    | Violate(v) => ids.contains(v.id)
    | _ => true
  }
  pure def dispatch(s: State, m: Message): Result = match m {
    | Mine(dh) => if (dh > 0 and s.height + dh <= maxWord) Accepted({...s, height: s.height + dh}) else Rejected("invalid height")
    | OpenEdge(o) => open(s, o.terms, o.a, o.b, o.sameOwner)
    | Exit(a) => ownerExit(s, a)
    | _ => if (s.life != Live) Rejected("edge not live") else if (not(knownWorkId(m))) Rejected("unknown work ID") else match m {
      | Authorize(a) => {
        val old = s.a.jobs.get(a.id)
        val j = {...noJob, present: true, price: a.price, anchor: a.anchor, workerConsent: a.worker, payerConsent: a.payer}
        // Anchor to a previously finalized block. The including block can
        // still gain a record in a later transaction at the same height.
        val conforming = local(a.id) and a.anchor >= s.openedAt and a.anchor < s.height
          and (s.kind == Absent or a.anchor < s.t0) and jobTerms(s, j, s.a)
        val wa = s.a.honest and jobConsent(a.worker)
        val pa = s.b.honest and jobConsent(a.payer)
        if (old.present) Rejected("work ID used")
        else if ((wa and (s.a.draining or frozen(s, s.a))) or (pa and (s.b.draining or frozen(s, s.b))) or ((wa or pa) and not(conforming)))
          Rejected("job outside honest authorization")
        else Accepted({...s, a: {...s.a, jobs: s.a.jobs.set(a.id, {...j, conforming: conforming})}})
      }
      | SignResult(r) => {
        val j = s.a.jobs.get(r.id)
        if (not(j.present) or not(Set(0, 1, 2).contains(r.body)) or (s.a.honest and
          (r.body == 2 or (j.results.size() > 0 and not(j.results.contains(r.body)))))) Rejected("result refused")
        else Accepted({...s, a: {...s.a, jobs: s.a.jobs.set(r.id, {...j, results: j.results.union(Set(r.body)), verified: j.verified and j.results.contains(r.body)})}})
      }
      | VerifyResult(id) => {
        val j = s.b.jobs.get(id)
        if (j.results.size() == 0) Rejected("no result")
        else Accepted({...s, b: {...s.b, jobs: s.b.jobs.set(id, {...j, verified: true})}})
      }
      | Certify(c) => {
        val n = c.n
        val j = s.b.jobs.get(if (c.id < 0) 0 else c.id)
        val jobOK = c.id < 0 or (local(c.id) and j.present and not(j.paid) and j.verified and n >= highest(s.a) + j.price)
        if (n < 0 or n > s.a.offer.terms.cap or (s.a.honest and (frozen(s, s.a) or n < highest(s.a) or not(jobOK)))) Rejected("certificate refused")
        else Accepted({...s, a: {...s.a, signed: s.a.signed.union(Set(n))}, b: {...s.b, inFlight: s.b.inFlight.union(Set(n)),
          jobs: if (c.id < 0) s.b.jobs else s.b.jobs.set(c.id, {...j, paid: true})}})
      }
      | Drain => Accepted({...s, a: {...s.a, draining: true}})
      | Persist(n) => if (not(s.a.inFlight.contains(n))) Rejected("certificate not delivered")
          else Accepted({ ...s, a: { ...s.a, durable: s.a.durable.max(n), inFlight: s.a.inFlight.exclude(Set(n)) } })
      | Observe => if (s.kind == Absent) Rejected("no record") else Accepted({ ...s, a: { ...s.a, observed: true } })
      | SignStart(i) => if (not(i.present) or not(authentic(i.auth)) or i.fromHeight != s.height or not(inInterval(s, i.fromHeight, i.through))
          or (s.a.honest and (not(drained(s)) or frozen(s, s.a) or s.kind != Absent or i.owed != s.a.durable
            or not(s.a.signed.union(Set(0)).contains(i.own)) or s.a.signed.exists(n => n > i.own)))) Rejected("start signature refused")
          else Accepted({ ...s, a: { ...s.a, intent: i, draining: false, frozenThrough: s.a.frozenThrough.max(i.through) } })
      | SubmitStart => {
        val i = s.a.intent
        if (s.kind != Absent) Rejected("contest already started")
        else if (not(inInterval(s,i.fromHeight,i.through))) Rejected("outside validity")
        else if (i.own < 0 or i.own > s.a.offer.terms.cap or i.owed < 0 or i.owed > s.b.offer.terms.cap
          or (i.owed != 0 and not(s.b.signed.contains(i.owed)))) Rejected("invalid lane certificate")
        else if (not(i.present) or not(authentic(i.auth)) or not(statementClass(s.a,i.auth.owner))) Rejected("bad signature")
        else if (not(clockFits(s))) Rejected("deadline overflow")
        else Accepted(start(s, SignedStart))
      }
      | Expire => if (s.kind != Absent) Rejected("contest already started") else if (s.height < s.terms.horizon) Rejected("expiry unavailable")
          else if (not(clockFits(s))) Rejected("deadline overflow") else Accepted(start(s, Expiry))
      | Raise(a) => answer(s, a, true)
      | Concede(a) => answer(s, a, false)
      | Violate(v) => violate(s, v.ownJob, v.id, v.equivocation)
      | SignAgreed(c) => if (not(c.present) or not(authentic(c.auth)) or not(inInterval(s, c.fromHeight, c.through))
          or (s.a.honest and (not(drained(s)) or c.owed < s.a.durable or ids.exists(id => local(id) and s.b.jobs.get(id).results.size() > 0 and not(s.b.jobs.get(id).verified)))))
          Rejected("agreement signature refused") else Accepted({ ...s, a: { ...s.a, consent: c, agreedKnown: s.a.durable, draining: false, frozenThrough: s.a.frozenThrough.max(c.through) } })
      | Agreed => if (currentConsent(s, s.a, s.b) and currentConsent(s, s.b, s.a)) Accepted(settle(s, s.a.consent.own, s.b.consent.own, true))
          // The submitter provides its retained statement and both signatures.
          else if (s.a.consent.commitment != commitment(s)) Rejected("contest mismatch")
          else Rejected("agreement mismatch")
      | Contested(c) => if (c != commitment(s)) Rejected("contest mismatch") else if (not(canContest(s, c)))
          Rejected("contest not mature") else Accepted(settle(s, s.a.lane, s.b.lane, false))
      | _ => Rejected("unknown move")
    }
  }
  pure def perspective(s: State, e: Event): State = {
    val n = { ...s, a: { ...s.a, previous: s.a.lane, previousHow: s.a.how }, b: { ...s.b, previous: s.b.lane, previousHow: s.b.how } }
    if (e.sideB) swap(n) else n
  }
  pure def orient(e: Event, result: Result): Result = if (e.sideB) swapResult(result) else result
  pure def transition(s: State, e: Event): Result = orient(e, dispatch(perspective(s, e), e.msg))
  pure def ok(r: Result): bool = match r { | Accepted(_) => true | Rejected(_) => false }
  pure def worth(x: Side): int = x.paid + x.bill.remainder
  pure def conserved(s: State): bool = worth(s.a) + worth(s.b) + s.fees +
    (if (s.life == Live) locked(s.a.offer.terms) + locked(s.b.offer.terms) + reserve else 0) == s.total
  pure def solvent(x: Side): bool = {
    val b = x.bill
    b.debt >= 0 and b.debt <= x.offer.terms.cap and b.forfeit >= 0 and b.forfeit <= x.offer.terms.deposit
      and b.by.violation + b.by.understate + b.by.miss == b.forfeit and x.paid >= 0
  }
  pure def exact(x: Side): bool = x.bill.forfeit == min(x.offer.terms.deposit, sumFaults(x.offer.terms, x.bill.proven))
  pure def factsExact(s: State, x: Side): bool = {
    val f = x.bill.proven
    val o = x.outcome
    all {
      f.contains(Violation) == o.slashed,
      f.contains(Miss) == o.defaulted,
      f.contains(Understate) == (o.opener and o.floor > o.claim),
      not(f.contains(Miss) and f.contains(Understate)),
      s.life == Closed implies all {
        o.slashed == x.slashed, o.floor == x.lane, o.claim == x.claim, o.opener == x.opener,
      },
      f.contains(Miss) == (x.how == DefaultedAt),
      o.defaulted == (o.unresolved and o.height >= x.deadline),
    }
  }
  pure def attribution(x: Side): bool = {
    val b = x.bill
    val t = x.offer.terms
    val v = if (x.outcome.slashed) t.penalty.violation else 0
    val u = if (b.proven.contains(Understate)) min(t.deposit - v, t.penalty.understate) else 0
    b.by.violation == v and b.by.understate == u and b.by.miss == (if (b.proven.contains(Miss)) min(t.deposit - v - u, t.penalty.miss) else 0)
      and faults.forall(k => b.proven.contains(k) or amount(b.by, k) == 0)
  }
  pure def route(x: Side): bool = {
    val b = x.bill
    b.toOther == min(b.forfeit, x.offer.terms.award) and b.remainder == b.forfeit - b.toOther
      and (b.remainder > 0 implies b.dest == x.offer.terms.dest)
  }
  pure def payExact(s: State, x: Side, y: Side): bool = {
    val fee = if (s.agreed) agreedFee else contestedFee
    s.life == Closed implies x.paid == x.bill.keep + y.bill.debt + y.bill.toOther + (if (x.offer.feePayer) reserve - fee else 0)
      and x.payout == (if (x.outcome.exit) NoDeleg else x.offer.funds.payout)
  }
  pure def pots(x: Side): bool = {
    val t = x.offer.terms
    val b = x.bill
    Set(0, 1, 2, t.cap).forall(n => n <= t.cap implies {
      val a = assess(t, n, b.proven)
      a.forfeit == b.forfeit and a.toOther == b.toOther and a.remainder == b.remainder
    }) and faults.powerset().forall(f => assess(t, x.outcome.finalLane, f).debt == b.debt)
      and b.capLeft == t.cap - b.debt and b.depositLeft == t.deposit - b.forfeit and b.keep == b.capLeft + b.depositLeft
  }
  pure def once(s: State, x: Side): bool = s.settlements == bit(s.life == Closed) and x.dispositions == bit(s.life == Closed and x.slashed)
  pure def proof(s: State, x: Side): bool = {
    val j = x.jobs.get(x.witness)
    x.slashed implies all {
      x.offer.terms.penalty.violation > 0, local(x.witness), j.present, jobConsent(j.workerConsent), jobConsent(j.payerConsent),
      j.price > 0, j.price <= x.offer.terms.jobPriceMax, j.anchor >= 0, j.anchor < s.t0, j.anchor <= s.height,
      j.anchor + span(s.terms) + s.terms.grace < s.terms.horizon, badResult(j, x.equivocation),
    }
  }
  pure def lanes(s: State, x: Side): bool = x.lane >= x.previous and x.lane <= x.offer.terms.cap
    and (s.life == Closed implies x.outcome.finalLane >= x.outcome.floor and x.outcome.finalLane <= x.offer.terms.cap)
  pure def oneResolution(s: State, x: Side): bool = s.starts == bit(s.kind != Absent)
    and x.resolutions == bit(Set(Responded, Conceded, DefaultedAt).contains(x.how))
    and (not(Set(NoTurn, Unresolved).contains(x.previousHow)) implies x.how == x.previousHow)
  pure def preserved(s: State, x: Side, y: Side): bool = y.lane >= x.submitted
    and (s.life == Closed implies y.outcome.finalLane >= x.submitted)
  pure def honestPenalty(x: Side): bool = x.honest implies not(x.bill.proven.contains(Understate) or x.bill.proven.contains(Violation))
  pure def timelyPenalty(x: Side): bool = x.outcome.timelyResolution implies not(x.bill.proven.contains(Miss))
  pure def coverageFor(s: State): bool = ids.forall(id => {
    val j = s.a.jobs.get(id)
    val t = s.terms
    val eligible = s.life == Live and s.a.offer.terms.penalty.violation > 0 and j.conforming and jobConsent(j.workerConsent) and jobConsent(j.payerConsent)
    eligible implies all {
      j.anchor + t.e >= j.anchor + span(t) + t.filing,
      s.height < j.anchor + t.e implies not(canContest(s, commitment(s))),
      Bool.forall(equiv => badResult(j, equiv) and (s.kind != Absent or clockFits(s)) implies
        (evidenceError(s, true, id, equiv) == "") == not(s.a.slashed)),
    }
  })
  pure def answerFor(s: State, n: int): Answer = {startId: s.startId, signerIsMover: true, owner: s.a.offer.aliased, payerIsOther: true, amount: n}
  pure def windowsFor(s: State): bool = {
    val a = answerFor(s, s.a.durable)
    s.life == Live and s.kind != Absent implies all {
      s.t0 + s.terms.w <= maxWord, s.t0 + s.terms.e <= maxWord,
      s.height >= s.t0 + s.terms.w implies answerError(s, a, false) != "" and answerError(s, a, true) != "",
      (s.height < s.t0 + s.terms.e or s.height < s.t0 + s.terms.w) implies not(canContest(s, commitment(s))),
    }
  }
  pure def bounded(s: State, x: Side): bool = {
    val f = x.offer.funds
    val t = x.offer.terms
    val xs = f.coins
    not(f.auth.owner) and t.deposit > 0 implies xs.length() > 0 and xs.indices().forall(i => {
      val d = xs.nth(i).delegation
      d == xs.nth(0).delegation and (match d {
        | Scoped(sc) => all {t.deposit <= sc.maxDeposit, t.award <= sc.maxAward, t.dest == sc.remainder,
          t.jobPriceMax <= sc.maxJobPrice, rentUntil(s.terms) <= sc.expiry, x.bill.forfeit <= sc.maxDeposit, x.bill.toOther <= sc.maxAward,
          x.slashed implies x.jobs.get(x.witness).price <= sc.maxJobPrice and x.jobs.get(x.witness).anchor + span(s.terms) + s.terms.grace < sc.expiry}
        | _ => false
      })
    })
  }
  pure def expiryBound(s: State, x: Side): bool = {
    val f = x.offer.funds
    s.life == Live and s.kind != Absent and s.t0 <= s.terms.horizon and not(f.auth.owner) and x.offer.terms.deposit > 0 implies
      f.coins.indices().forall(i => match f.coins.nth(i).delegation {
        | Scoped(sc) => {
          val n = {...s, height: s.t0 + max(s.terms.e, s.terms.w)}
          n.height <= sc.expiry and canContest(n, commitment(n))
        }
        | _ => false
      })
  }
  pure def jobTimes(s: State, x: Side): bool = ids.forall(id => {
    val j = x.jobs.get(id)
    validJob(s, id, j, x) implies all {s.terms.admission > 0, s.terms.dispatch > 0, s.terms.delivery > 0, s.terms.grace > 0,
      j.anchor + span(s.terms) + s.terms.grace < s.terms.horizon, j.price > 0, j.price <= x.offer.terms.jobPriceMax}
  })
  pure def fullCharge(x: Side): bool = {
    val t = x.offer.terms
    covered(t) implies (x.bill.forfeit == sumFaults(t, x.bill.proven) and x.bill.proven.forall(k => amount(x.bill.by, k) == amount(t.penalty, k)))
  }
  pure def marginal(x: Side): bool = {
    val t = x.offer.terms
    val f = x.bill.proven
    val discount = sumFaults(t, f) - x.bill.forfeit
    f.forall(k => {
      val others = f.exclude(Set(k))
      x.bill.forfeit - assess(t, x.bill.debt, others).forfeit == min(amount(t.penalty, k), max(0, t.deposit - sumFaults(t, others)))
    }) and discount >= 0 and (discount > 0 implies not(covered(t)) and x.bill.forfeit == t.deposit)
  }
  pure def after(s: State, r: Result): State = match r { | Accepted(n) => n | Rejected(_) => s }
  pure def perform(s: State, b: bool, m: Message): State = after(s, transition(s, {sideB: b, msg: m}))
  // A1 is a kernel predicate. Model the mover willing to send any legal
  // statement here; E4 can constrain an honest endpoint's choice separately.
  pure def partition(s: State): bool = {
    val n = { ...s, a: { ...s.a, honest: false } }
    val a = answerFor(s, 0)
    s.life == Live and s.a.how == Unresolved implies all {
      (answerError(n, a, false) == "") == (s.height < s.t0 + s.terms.w),
      answerError(n, { ...a, signerIsMover: false }, false) != "",
    }
  }
  pure def raiseWindow(s: State): bool = {
    val n = {...s, a: {...s.a, honest: false}}
    val a = answerFor(n, 0)
    s.life == Live and s.kind != Absent implies s.b.signed.forall(v =>
      v > s.b.lane and v <= s.b.offer.terms.cap implies
        (answerError(n, {...a, amount: v}, true) == "") == (s.height < s.t0 + s.terms.w)
        and answerError(n, {...a, amount: v, signerIsMover: false}, true) != "")
  }
  pure def pairedClose(s: State, c: State, fa: int, fb: int, agreed: bool): bool = {
    val cc = settle(c, fa, fb, agreed)
    val dd = settle(s, fa, fb, agreed)
    val t = s.a.offer.terms
    val mu = dd.a.bill.forfeit - cc.a.bill.forfeit
    all {
      cc.a.payout == dd.a.payout, cc.b.payout == dd.b.payout, cc.b.bill.remainder == dd.b.bill.remainder,
      cc.a.bill.dest == dd.a.bill.dest, cc.b.bill.dest == dd.b.bill.dest, cc.fees == dd.fees, c.fees == s.fees,
      dd.b.paid - cc.b.paid + dd.a.bill.remainder - cc.a.bill.remainder == mu,
      not(s.sameOwner) implies cc.a.paid - dd.a.paid == mu,
      (covered(t) or not(s.a.slashed)) implies mu == t.penalty.miss,
    }
  }
  pure def payoff(s: State): bool = {
    val earlier = {...s, height: s.t0, a: {...s.a, honest: false}}
    val spoke = after(earlier, answer(earlier, answerFor(earlier, 0), false))
    val later = max(s.height, max(s.a.deadline, s.t0 + s.terms.e))
    val c = {...spoke, height: later}
    // A2 compares equal effective exits. With aliased keys the canonical
    // concession exits; the default branch can record the same Owner exit.
    val exit = {...answerFor(s, 0), owner: true}
    val defaultState = if (s.a.offer.aliased and not(s.a.exited))
      after(s, ownerExit(perspective(s, { sideB: false, msg: Exit(exit) }), exit)) else s
    val d = {...defaultState, height: later}
    s.life == Live and s.a.how == Unresolved implies all {
      c.a.lane == s.a.lane, c.b.lane == s.b.lane, c.a.exited == d.a.exited,
      pairedClose(d, c, s.a.lane, s.b.lane, false),
      s.a.consent.present and s.b.consent.present and s.a.consent.own >= s.a.lane and s.a.consent.own <= s.a.offer.terms.cap
        and s.b.consent.own >= s.b.lane and s.b.consent.own <= s.b.offer.terms.cap implies pairedClose(d, c, s.a.consent.own, s.b.consent.own, true),
    }
  }
  pure def opportunity(s: State): bool = {
    val x = s.a
    // Observe the finalized Start at H. The first possible inclusion is H + 1.
    val inclusion = {...s, height: s.t0 + 1, a: {...x, observed: true, honest: true}}
    all {
      x.how != NoTurn implies x.issued == s.t0 and x.deadline == x.issued + s.terms.w,
      x.bill.proven.contains(Miss) implies x.resolvedAt >= x.issued + s.terms.w,
      s.life == Live and x.how == Unresolved and s.height == s.t0 implies
        inclusion.height <= maxWord and timely(inclusion, inclusion.a)
        and ok(answer(inclusion, answerFor(inclusion, x.durable), x.durable > s.b.lane)),
    }
  }
  pure def zeroPot(s: State): bool = s.a.offer.terms.deposit == 0 implies
    s.a.bill.forfeit == 0 and (s.life == Live implies ids.forall(id => evidenceError(s, true, id, false) != "" and evidenceError(s, true, id, true) != ""))
  pure def commutes(s: State, na: int, nb: int): bool = {
    val a = answerFor(s, na)
    val b = answerFor(swap(s), nb)
    val sa = answer(s, a, na != 0)
    val sb = answer(swap(s), b, nb != 0)
    // The previous-lane ghost records the immediate predecessor, so compare
    // the protocol and resolution states before stamping that ghost.
    ok(sa) and ok(sb) implies
      swapResult(answer(swap(after(s, sa)), b, nb != 0)) == answer(swap(after(swap(s), sb)), a, na != 0)
  }
  pure def mature(s: State): bool = s.life == Live and s.kind != Absent and s.height >= s.t0 + s.terms.w.max(s.terms.e)
    implies canContest(s, commitment(s))

  pure def haltSide(before: State, n: State, x: Side, y: Side): bool =
    not(timely(before, x) and (defaultDue(n, y) or (y.how == DefaultedAt and x.how != DefaultedAt)))
  pure def scopeClockSame(s: State, n: State, x: Side): bool = x.offer.funds.coins.indices().forall(i =>
    match x.offer.funds.coins.nth(i).delegation {
      | Scoped(sc) => (s.height >= sc.expiry) == (n.height >= sc.expiry)
      | _ => true
    })
  pure def halt(s: State, e: Event, n: State): bool = match e.msg {
    | Mine(_) => true
    | _ => n.height == s.height and haltSide(s, n, s.a, n.a) and haltSide(s, n, s.b, n.b) and
        (s.life == Live implies (s.height >= s.terms.horizon) == (n.height >= n.terms.horizon) and scopeClockSame(s, n, s.a) and scopeClockSame(s, n, s.b)) and
        (s.kind != Absent implies (s.height >= s.t0 + s.terms.e) == (n.height >= n.t0 + n.terms.e))
  }
  var s: State
  var symmetric: bool
  var stopped: bool
  action init = {
    nondet a = Bool.oneOf()
    nondet b = Bool.oneOf()
    all {s' = initial(a, b), symmetric' = true, stopped' = true}
  }
  // The two observations use the same canonical dispatcher as the next state.
  pure def checkedTransition(st: State, e: Event): { state: State, symmetric: bool, stopped: bool } = {
    val input = perspective(st, e)
    val result = dispatch(input, e.msg)
    val out = orient(e, result)
    val reflected = swapEvent(e)
    val n = after(st, out)
    { state: n, stopped: halt(st, e, n),
      symmetric: perspective(swap(st), reflected) == input and reflected.msg == e.msg and orient(reflected, result) == swapResult(out) }
  }
  action take(e: Event): bool = {
    val n = checkedTransition(s, e)
    all { s' = n.state, symmetric' = n.symmetric, stopped' = n.stopped }
  }
  pure def intent(s: State, n: int, m: int, owns: bool): Intent = {present: true, own: n, owed: m, auth: if (owns) owner else node, fromHeight: s.height, through: min(maxWord, s.height + 2)}
  pure def consent(s: State, n: int, m: int, owns: bool): Consent = {present: true, own: n, owed: m, auth: if (owns) owner else node, fromHeight: s.height, through: min(maxWord, s.height + 2), commitment: commitment(s)}
  pure def openMsg(t: Terms, a: Offer, b: Offer, same: bool): Message = OpenEdge({terms: t, a: a, b: b, sameOwner: same})
  pure def jobMsg(id: int, price: int, anchor: int, wa: Auth, pa: Auth): Message = Authorize({id: id, price: price, anchor: anchor, worker: wa, payer: pa})
  pure def evidence(id: int): Message = Violate({ownJob: true, id: id, equivocation: false})
  pure def signedResult(id: int, body: int): Message = SignResult({id: id, body: body})
  pure def cert(n: int): Message = Certify({n: n, id: -1})
  pure def proposal(i: int): Message = {
    val a = offer(staked, true)
    val b = offer(staked, false)
    val u = offer(uncovered, true)
    val zero = offer(emptyTerms, false)
    val one = {...emptyTerms, cap: 2, jobPriceMax: 0}
    if (i == 0) openMsg(times, a, b, false)
    else if (i == 1) openMsg({...times, w: 6, filing: 2}, u, b, false)
    else if (i == 2) openMsg({...times, filing: 0}, offer({...uncovered, penalty: {understate: 2, violation: 1, miss: 2}}, true), b, true)
    else if (i == 3) openMsg({...times, e: 0, filing: 0}, offer(one, true), zero, false)
    else if (i == 4) openMsg({...times, filing: 0}, u, {...b, funds: {...b.funds, auth: owner}}, false)
    else if (i == 5) {
      val weak = offer({...emptyTerms, cap: 2, jobPriceMax: 2}, false)
      val own = offer({...staked, dest: Own(false)}, true)
      openMsg(times, {...own, funds: {...own.funds, auth: owner}}, weak, false)
    } else if (i == 6) openMsg(times, {...a, funds: {...a.funds, coins: [coin(1, Plain), coin(funded(staked, true) - 1, Scoped(permission))]}}, b, false)
    else if (i == 7) openMsg(times, {...a, funds: {...a.funds, coins: [coin(1, Scoped({...permission, remainder: Outside(1)})), coin(funded(staked, true) - 1, Scoped(permission))]}}, b, false)
    else openMsg(times, {...a, aliased: true}, b, false)
  }
  action drive(st: State, applyEvent: Event => bool): bool = {
    nondet sideB = Bool.oneOf()
    val n = if (sideB) swap(st) else st
    nondet flag = Bool.oneOf()
    nondet flag2 = Bool.oneOf()
    nondet amount = Set(0, 1, 2).oneOf()
    nondet other = Set(0, 1, 2).oneOf()
    nondet id = ids.oneOf()
    nondet profile = 0.to(8).oneOf()
    nondet op = 0.to(19).oneOf()
    val a = answerFor(n, amount)
    val m = if (op == 0) proposal(profile)
      else if (op == 1) Mine(if (flag) 1 + amount else if (flag2) n.terms.horizon else maxWord - n.height)
      else if (op == 2) jobMsg(id, amount, if (flag) n.height - 1 else n.height, node, node)
      else if (op == 3) jobMsg(id, 1, n.height - 1, {...node, signed: flag}, {...node, ownSlot: flag2})
      else if (op == 4) signedResult(id, amount)
      else if (op == 5) VerifyResult(id)
      else if (op == 6) Certify({n: amount, id: if (flag) - 1 else id})
      else if (op == 7) Persist(amount)
      else if (op == 8) Observe
      else if (op == 9) SignStart(intent(n, amount, other, flag))
      else if (op == 10) SubmitStart
      else if (op == 11) Expire
      else if (op == 12) Raise({...a, payerIsOther: flag, owner: flag2})
      else if (op == 13) Concede({...a, signerIsMover: flag, owner: flag2})
      else if (op == 14) Exit({...a, owner: flag})
      else if (op == 15) Violate({ownJob: flag, id: id, equivocation: flag2})
      else if (op == 16) SignAgreed(consent(n, amount, other, flag))
      else if (op == 17) Agreed
      else if (op == 18) Drain
      else Contested(if (flag) commitment(n) else 0)
    applyEvent({sideB: sideB, msg: m})
  }
  action step = drive(s, take)
  val valueConserved = conserved(s)
  val potsSolvent = solvent(s.a) and solvent(s.b)
  val forfeitExact = exact(s.a) and exact(s.b)
  val provenExact = factsExact(s, s.a) and factsExact(s, s.b)
  val attributionExact = attribution(s.a) and attribution(s.b)
  val routeExact = route(s.a) and route(s.b) and payExact(s, s.a, s.b) and payExact(s, s.b, s.a)
  val potsDoNotMix = s.life == Closed implies pots(s.a) and pots(s.b)
  val oneDisposition = once(s, s.a) and once(s, s.b)
  val slashHasProof = proof(s, s.a) and proof(s, s.b)
  val lanesMonotone = lanes(s, s.a) and lanes(s, s.b)
  val oneContestOneResolution = oneResolution(s, s.a) and oneResolution(s, s.b)
  val raisesRemainAvailable = raiseWindow(s) and raiseWindow(swap(s))
  val submittedPreserved = preserved(s, s.a, s.b) and preserved(s, s.b, s.a)
  val honestNotPenalisedForCheating = honestPenalty(s.a) and honestPenalty(s.b)
  val timelyNotDefaulted = timelyPenalty(s.a) and timelyPenalty(s.b)
  val coverage = coverageFor(s) and coverageFor(swap(s))
  val windows = windowsFor(s) and windowsFor(swap(s))
  val delegationBounded = bounded(s, s.a) and bounded(s, s.b)
  val expiryConditional = expiryBound(s, s.a) and expiryBound(s, s.b)
  val jobTiming = jobTimes(s, s.a) and jobTimes(s, s.b)
  val coveredExact = fullCharge(s.a) and fullCharge(s.b)
  val mirror = symmetric
  val uncoveredExact = marginal(s.a) and marginal(s.b)
  val haltFreezes = stopped
  val deadlinePartition = partition(s) and partition(swap(s))
  val concessionPayoff = payoff(s) and payoff(swap(s))
  val fullOpportunity = opportunity(s) and opportunity(swap(s))
  val independentTurns = s.life == Live and timely(s, s.a) and timely(s, s.b) implies
    s.b.signed.union(Set(0)).forall(a => s.a.signed.union(Set(0)).forall(b => commutes(s, a, b)))
  val unilateralEligibility = mature(s)
  val zeroDeposit = zeroPot(s) and zeroPot(swap(s))
}
