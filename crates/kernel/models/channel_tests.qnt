module channel_tests {
  import channel. * from "./channel"
  import channel_settlement. * from "./channel_settlement"
  import deposit_scope. * from "./deposit_scope"

  action begin = all {s' = initial(false, false), symmetric' = true, stopped' = true}
  pure def opened(t: SideTerms, ha: bool, hb: bool): State = {
    val n = perform(initial(ha, hb), false, openMsg(times, offer(t, true), offer(staked, false), false))
    perform(n, false, Mine(1))
  }
  pure val both = opened(staked, false, false)
  pure val thin = opened(uncovered, false, false)
  pure def signedByA(n: State, own: int, owed: int): State = perform(perform(n, false, SignStart(intent(n, own, owed, false))), false, SubmitStart)
  pure def expired(n: State): State = perform(perform(n, false, Mine(n.terms.horizon)), false, Expire)
  pure def atEnd(n: State): State = perform(n, false, Mine(max(n.terms.e, n.terms.w)))
  pure def closed(n: State): State = perform(n, false, Contested(commitment(n)))
  pure def answered(n: State, b: bool, v: int): State = perform(n, b, Raise(answerFor(n, v)))
  pure def concedeAt(n: State, b: bool): State = perform(n, b, Concede(answerFor(n, 0)))
  pure def jobAt(n: State, b: bool, id: int, price: int): State = perform(n, b, jobMsg(id, price, n.height - 1, node, node))
  pure def withProof(n: State, b: bool, id: int): State = perform(jobAt(n, b, id, 1), b, signedResult(id, 2))
  pure def violation(n: State, b: bool, id: int): State = perform(withProof(n, b, id), b, evidence(id))
  pure def agreeOn(n: State, a: int, b: int): State = perform(perform(n, false, SignAgreed(consent(n, a, b, false))), true, SignAgreed(consent(n, b, a, false)))
  pure val offline = closed(atEnd(expired(opened(staked, true, true))))
  pure val discounted = closed(atEnd(violation(thin, false, 0)))
  pure def understate(n: State): State = answered(signedByA(perform(n, false, cert(2)), 0, 0), true, 2)

  pure def lateCert(b: bool): bool = {
    val n = opened(staked, true, true)
    val e = expired(perform(perform(n, b, cert(1)), not(b), Persist(1)))
    val r = answered(e, not(b), 1)
    val high = perform(perform(r, b, cert(2)), not(b), Persist(2))
    val f = closed(atEnd(answered(high, not(b), 2)))
    val x = if (b) swap(f) else f
    x.life == Closed and x.a.bill.debt == 2 and x.b.durable == 2 and x.b.submitted == 2 and x.b.resolutions == 1 and preserved(x, x.b, x.a)
  }
  run lateCertificateTest = begin.expect(lateCert(false) and lateCert(true))
  run openerRaiseTest = {
    val c = perform(perform(opened(staked, true, false), true, cert(1)), false, Persist(1))
    val signed = perform(c, false, SignStart(intent(c, 0, 1, false)))
    val p = perform(perform(signed, true, cert(2)), false, Persist(2))
    val start = perform(p, false, SubmitStart)
    val f = closed(atEnd(answered(start, false, 2)))
    begin.expect(f.life == Closed and f.a.durable == 2 and start.a.submitted == 1 and f.a.submitted == 2 and f.a.resolutions == 0 and f.b.bill.debt == 2 and preserved(f, f.a, f.b))
  }
  run neutralTwoResponsesTest = {
    val n = expired(perform(perform(both, false, cert(2)), true, cert(1)))
    val ab = answered(answered(n, false, 1), true, 2)
    val ba = answered(answered(n, true, 2), false, 1)
    begin.expect(ab.a.lane == 2 and ab.b.lane == 1 and ba.a.lane == 2 and ba.b.lane == 1 and commutes(n, 1, 2))
  }
  run aliasStatementTest = {
    val n=expired(perform(initial(false,false),false,proposal(8)))
    val c=answerFor(n,0)
    val defaulted=perform(n,false,Mine(n.terms.w))
    begin.expect(dispatch(n,Concede({...c,owner:false}))==Rejected("bad signature")
      and perform(n,false,Concede(c)).a.exited and dispatch(defaulted,Concede({...c,owner:false}))==Rejected("turn ended")
      and partition(n) and payoff(n))
  }
  run bothSlashedBothDefaultedTest = {
    val j = withProof(withProof(both, false, 0), true, 0)
    val r = perform(j, false, evidence(0))
    val n = perform(perform(r, false, Mine(1)), true, evidence(0))
    val f = closed(atEnd(n))
    begin.expect(r.kind == Evidence and n.a.deadline == r.a.deadline and f.a.slashed and f.b.slashed and
      f.a.bill.proven == Set(Violation, Miss) and f.b.bill.proven == Set(Violation, Miss) and f.a.bill.by.miss == 1
      and conserved(f) and solvent(f.a) and solvent(f.b))
  }
  run lateEvidenceTest = {
    val n = signedByA(jobAt(both, false, 0, 1), 0, 0)
    val d = perform(perform(n, false, Mine(times.e + 1)), false, signedResult(0, 2))
    val f = perform(d, false, evidence(0))
    begin.expect(canContest(d, commitment(d)) and f.a.slashed and coverageFor(d) and coverageFor(f))
  }
  run immediateAgreementTest = {
    val n = signedByA(both, 0, 0)
    val c = agreeOn(n, 1, 0)
    val f = perform(c, false, Agreed)
    val d = perform(c, false, Mine(times.w))
    begin.expect(f.life == Closed and f.a.bill.debt == 1 and f.a.bill.proven == Set() and f.height == n.t0
      and dispatch(d, Agreed) == Rejected("contest mismatch") and not(canContest(d, commitment(d))))
  }
  run ownerExitTest = {
    val n = concedeAt(expired(both), false)
    val f = closed(atEnd(perform(n, false, Exit({...answerFor(n, 0), owner: true}))))
    begin.expect(f.life == Closed and n.a.how == Conceded and not(n.a.exited) and f.a.payout == NoDeleg and f.b.payout == Scoped(permission))
  }
  run offlineHonestTest = {
    val f = closed(atEnd(concedeAt(expired(opened(staked, true, true)), false)))
    begin.expect(f.a.how == Conceded and f.a.bill.by.miss == 0 and f.b.how == DefaultedAt and f.b.bill.by.miss == 1)
  }
  run jobIdentityTest = {
    val n = withProof(withProof(both, false, 2), false, 1)
    val f = perform(n, false, evidence(0))
    begin.expect(n.a.jobs.get(2).results == Set(2) and n.a.jobs.get(1).results == Set(2) and
      not(ok(dispatch(n, evidence(2)))) and not(f.a.slashed) and ok(dispatch(n, evidence(1))))
  }
  run sameBlockTest = {
    val j = perform(both, false, jobMsg(0, 1, both.height, node, node))
    val n = perform(signedByA(j, 0, 0), false, signedResult(0, 2))
    begin.expect(n.a.jobs.get(0).anchor == n.t0 and not(ok(dispatch(n, evidence(0)))) and not(ok(dispatch(perform(j, false, signedResult(0, 2)), evidence(0)))))
  }
  run filingSlackTest = {
    val n = withProof(both, false, 0)
    val j = n.a.jobs.get(0)
    begin.expect(j.conforming and j.anchor + n.terms.e > j.anchor + span(n.terms) + n.terms.filing and coverageFor(n))
  }
  run inFlightDrainTest = {
    val j = jobAt(opened(staked, true, true), true, 0, 1)
    val d = perform(j, false, Drain)
    val i = intent(d, 0, 0, false)
    val result = perform(d, true, signedResult(0, 0))
    val p = perform(perform(result, false, VerifyResult(0)), false, Certify({n: 1, id: 0}))
    begin.expect(not(ok(dispatch(d, SignStart(i)))) and not(ok(dispatch(d, SignAgreed(consent(d, 0, 0, false)))))
      and not(ok(dispatch(d, jobMsg(1, 1, d.height - 1, node, node)))) and ok(dispatch(p, SignStart(intent(p, 1, 0, false))))
      and ok(dispatch(perform(d, false, Mine(5)), SignStart(intent(perform(d, false, Mine(5)), 0, 0, false)))))
  }
  run overlappingConsentTest = {
    val n = opened(staked, true, false)
    val long = perform(n, false, SignAgreed({...consent(n, 0, 0, false), through: 7}))
    val short = perform(long, false, SignAgreed({...consent(n, 0, 0, false), through: 3}))
    val later = perform(short, false, Mine(2))
    begin.expect(later.a.consent.through == 3 and not(ok(dispatch(later, cert(1)))))
  }
  run slotAndAuthorityTest = {
    val a = offer(staked, true)
    val b = offer(staked, false)
    val n = initial(true, false)
    val c = perform(n, false, openMsg(times, a, b, true))
    val bad = {...node, signedOwner: true}
    begin.expect(c.sameOwner and c.a.honest == c.b.honest and not(ok(open(n, times, {...a, funds: {...a.funds, auth: {...node, ownSlot: false}}}, b, true)))
      and not(ok(dispatch(c, SignAgreed({...consent(c, 0, 0, false), auth: bad})))) and not(ok(dispatch(c, SignStart({...intent(c, 0, 0, false), auth: bad})))))
  }
  run sameOwnerAccountingTest = {
    val n = perform(initial(true, false), true, proposal(2))
    val f = closed(atEnd(expired(n)))
    begin.expect(f.life == Closed and f.sameOwner and f.a.honest == f.b.honest and conserved(f)
      and Set(f.a, f.b).forall(x => solvent(x) and exact(x) and factsExact(f, x) and attribution(x) and route(x) and pots(x)
        and once(f, x) and proof(f, x) and lanes(f, x) and oneResolution(f, x)))
  }
  run scopeExpiryTest = {
    val n = signedByA(both, 0, 0)
    val late = perform(perform(both, false, Mine(permission.expiry)), false, Expire)
    begin.expect(expiryBound(n, n.a) and late.t0 > permission.expiry and not(canContest(late, commitment(late))))
  }
  run haltSegmentTest = {
    val n = expired(both)
    val x = perform(perform(n, true, Observe), false, cert(1))
    val y = perform(x, true, Persist(1))
    begin.expect(y.height == n.height and timely(y, y.a) and timely(y, y.b) and not(canContest(y, commitment(y))))
  }
  run zeroDepositTest = {
    val n = perform(initial(false, false), false, proposal(3))
    val e = expired(n)
    val d = perform(e, false, Mine(e.terms.w))
    val f = closed(d)
    begin.expect(n.life == Live and n.terms.filing == 0 and n.terms.e == 0 and timely(e, e.b) and not(canContest(e, commitment(e)))
      and zeroPot(e) and zeroPot(swap(e)) and f.life == Closed and f.b.bill.proven == Set(Miss) and f.b.bill.forfeit == 0)
  }
  run raiseWindowTest = {
    val e = expired(perform(both, true, cert(2)))
    val c = concedeAt(e, false)
    begin.expect(raiseWindow(c) and raiseWindow(perform(c, false, Mine(times.w))))
  }
  run fullRaiseWaitTest = {
    val e = expired(perform(initial(false, false), false, proposal(3)))
    val c = concedeAt(concedeAt(e, false), true)
    begin.expect(windowsFor(c) and closed(c).life == Live)
  }
  run zeroFilingTest = begin.expect(perform(initial(false, false), false, proposal(4)).life == Live)
  run saturatedMissTest = {
    val e = violation(thin, false, 0)
    val q = closed(atEnd(concedeAt(e, false)))
    begin.expect(q.life == Closed and discounted.a.bill.proven == Set(Violation, Miss) and discounted.a.bill.forfeit == 2
      and q.a.bill.forfeit == discounted.a.bill.forfeit and marginal(discounted.a) and payoff(e))
  }
  run saturatedUnderstateTest = {
    val r = understate(withProof(thin, false, 0))
    val f = closed(atEnd(perform(r, false, evidence(0))))
    begin.expect(f.a.bill.proven == Set(Violation, Understate) and f.a.bill.forfeit == 2 and f.a.bill.by.understate == 0 and marginal(f.a))
  }
  run violationAfterMissTest = {
    val t = {...uncovered, penalty: {understate: 1, violation: 2, miss: 1}}
    val n = atEnd(expired(withProof(opened(t, false, false), false, 0)))
    val clean = closed(n)
    val f = closed(perform(n, false, evidence(0)))
    begin.expect(f.a.bill.proven == Set(Violation, Miss) and f.a.bill.forfeit - clean.a.bill.forfeit == t.deposit - t.penalty.miss)
  }
  run checkedSumTest = {
    val t = {...staked, deposit: 200, penalty: {violation: 200, miss: 200, understate: 200}}
    val a = offer(t, true)
    val n = perform(initial(false, false), false, openMsg(times, {...a, funds: {...a.funds, auth: owner}}, offer(staked, false), false))
    val f = closed(atEnd(violation(perform(n, false, Mine(1)), false, 0)))
    begin.expect(f.life == Closed and sumFaults(t, f.a.bill.proven) > maxWord and f.a.bill.forfeit == 200 and exact(f.a))
  }
  run selfSlashDiscountTest = {
    val t = {...uncovered, penalty: {understate: 2, violation: 1, miss: 1}}
    val n = opened(t, false, false)
    val self = closed(atEnd(concedeAt(violation(n, false, 0), false)))
    val answeredDebt = closed(atEnd(understate(n)))
    begin.expect(self.a.bill.forfeit == 1 and answeredDebt.a.bill.forfeit == 2)
  }
  // Each mutation uses one independently named observation on a reachable state.
  run conservationTest = begin.expect(conserved(offline))
  run solvencyTest = begin.expect(solvent(discounted.a))
  run forfeitTest = begin.expect(exact(discounted.a))
  run provenTest = begin.expect(factsExact(offline, offline.a))
  run attributionTest = begin.expect(attribution(offline.a))
  run routeTest = begin.expect(route(discounted.a))
  run potsTest = begin.expect(pots(discounted.a) and pots(closed(atEnd(understate(both))).a))
  run countTest = begin.expect(once(discounted, discounted.a))
  run wrongWorkerTest = {
    val n = withProof(both, true, 0)
    val f = perform(n, false, Violate({ownJob: false, id: 0, equivocation: false}))
    begin.expect(proof(f, f.a))
  }
  run floorTest = {
    val n = signedByA(perform(perform(both, false, cert(2)), false, cert(1)), 2, 0)
    val f = answered(n, true, 1)
    begin.expect(lanes(f, f.a))
  }
  run statementTest = {
    val n = concedeAt(expired(both), false)
    begin.expect(not(ok(dispatch(n, Concede(answerFor(n, 0))))) and oneResolution(n, n.a))
  }
  run preservedTest = {
    val p = perform(perform(opened(staked, false, true), false, cert(2)), true, Persist(2))
    val f = closed(atEnd(answered(signedByA(p, 0, 0), true, 2)))
    begin.expect(preserved(f, f.b, f.a))
  }
  run honestWorkerTest = {
    val f = closed(atEnd(violation(opened(staked, true, false), false, 0)))
    begin.expect(honestPenalty(f.a))
  }
  run timelyChargeTest = {
    val f = closed(atEnd(concedeAt(expired(both), false)))
    begin.expect(timelyPenalty(f.a))
  }
  run filingMarginTest = {
    val n = perform(initial(false, false), false, openMsg({...times, e: 3}, offer(staked, true), offer(staked, false), false))
    val j = jobAt(perform(n, false, Mine(1)), false, 0, 1)
    begin.expect(coverageFor(j))
  }
  run windowTest = {
    val n = perform(expired(both), false, Mine(times.w))
    begin.expect(windowsFor(n))
  }
  run evidenceWaitTest = {
    val n = perform(concedeAt(signedByA(both, 0, 0), true), false, Mine(times.w))
    begin.expect(windowsFor(n))
  }
  pure def withScopes(first: Scope, second: Scope): Offer = {
    val a = offer(staked, true)
    {...a, funds: {...a.funds, coins: [coin(funded(staked, true) - 1, first), coin(1, second)], payout: NoDeleg}}
  }
  pure def scopedOpen(a: Offer): State = perform(initial(false, false), false, openMsg(times, a, offer(staked, false), false))
  run scopeTest = {
    val d = Scoped({...permission, remainder: Outside(1)})
    val n = scopedOpen(withScopes(d, d))
    begin.expect(bounded(n, n.a))
  }
  run plainTest = {
    val n = scopedOpen(withScopes(Plain, Plain))
    begin.expect(bounded(n, n.a))
  }
  run mixedScopeTest = {
    val n = scopedOpen(withScopes(Scoped(permission), Scoped({...permission, maxJobPrice: 3})))
    begin.expect(bounded(n, n.a))
  }
  run expiryLimitTest = {
    val d = Scoped({...permission, expiry: times.horizon + times.e - 1})
    val n = scopedOpen(withScopes(d, d))
    val e = perform(perform(n, false, Mine(times.horizon - 1)), false, Expire)
    begin.expect(expiryBound(e, e.a))
  }
  run jobPriceTest = {
    val n = jobAt(both, false, 0, 3)
    begin.expect(jobTimes(n, n.a))
  }
  run coveredTest = begin.expect(fullCharge(offline.a))
  run mirrorTest = {
    val e: Event = {sideB: false, msg: cert(1)}
    begin.expect(transition(swap(both), swapEvent(e)) == swapResult(transition(both, e)))
  }
  run marginalTest = begin.expect(marginal(discounted.a))
  run haltTest = {
    val n = expired(both)
    val e: Event = {sideB: false, msg: Concede(answerFor(n, 0))}
    begin.expect(halt(n, e, after(n, transition(n, e))))
  }
  run payerTagTest = {
    val n = expired(perform(both, true, cert(2)))
    begin.expect(not(ok(dispatch(n, Raise({...answerFor(n, 2), payerIsOther: false})))))
  }
  run neutralMissTest = begin.expect(offline.a.bill.proven == Set(Miss) and fullCharge(offline.a) and offline.a.bill.by.miss == 1)
  run earlyMissTest = {
    val f = perform(agreeOn(expired(both), 0, 0), false, Agreed)
    begin.expect(f.life == Closed and factsExact(f, f.a))
  }
  run lifetimeTest = {
    val o = offer(staked, true)
    val a = {...o, funds: {...o.funds, auth: owner}}
    val ob = offer(staked, false)
    val b = {...ob, funds: {...ob.funds, auth: owner}}
    begin.expect(not(ok(open(initial(true, true), {...times, horizon: 40}, a, b, false))))
  }
  run overflowTest = {
    val n = perform(both, false, Mine(maxWord - both.height))
    begin.expect(not(ok(dispatch(n, Expire))))
  }
  run recipientTest = {
    val o = offer({...staked, dest: EmptyDest}, true)
    begin.expect(not(ok(open(initial(false, false), times, {...o, funds: {...o.funds, auth: owner}}, offer(staked, false), false))))
  }
  run penaltyLimitTest = {
    val a = offer({...staked, penalty: {understate: 4, violation: 2, miss: 1}}, true)
    begin.expect(not(ok(open(initial(false, false), times, a, offer(staked, false), false))))
  }
  run secondProofTest = {
    val f = violation(both, false, 0)
    begin.expect(f.a.slashed and coverageFor(f))
  }
  run agreedDefaultTest = {
    val n = atEnd(expired(both))
    val f = perform(agreeOn(n, 0, 0), false, Agreed)
    begin.expect(f.life == Closed and f.a.bill.proven.contains(Miss) and f.b.bill.proven.contains(Miss))
  }
  run oneBlockResponseTest = {
    val start = signedByA(perform(both, false, cert(2)), 0, 0)
    val seen = perform(perform(start, true, Observe), true, Persist(2))
    val included = answered(perform(seen, true, Mine(1)), true, 2)
    val oneBlock = {...times, w: 1}
    begin.expect(not(ok(open(initial(false, false), oneBlock, offer(staked, true), offer(staked, false), false)))
      and opportunity(swap(seen)) and included.b.resolvedAt == start.height + 1 and included.a.lane == 2)
  }
  run evidenceDeadlineTest = {
    val n = perform(signedByA(withProof(both, false, 0), 0, 0), false, Mine(1))
    val f = perform(n, false, evidence(0))
    begin.expect(opportunity(swap(f)))
  }
  run feePayoffTest = {
    val t = {...emptyTerms, cap: 1, deposit: 1, penalty: {...noPenalty, miss: 1}, award: 1, dest: Outside(0)}
    val a = offer(t, true)
    val n = perform(initial(true, true), false, openMsg({...times, e: 0, filing: 0}, a, offer(emptyTerms, false), false))
    val e = expired(n)
    begin.expect(e.a.how == Unresolved and payoff(e))
  }
}
