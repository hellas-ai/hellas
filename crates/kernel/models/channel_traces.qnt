// Deterministic schedules for the Rust transaction replay. Every recorded input
// is evaluated by channel.transition, including refused transactions.
module channel_traces {
  import channel.* from "./channel"
  import channel_settlement.* from "./channel_settlement"
  import deposit_scope.* from "./deposit_scope"

  type Input = Genesis | Apply(Event)
  var input: Input
  var refusal: str
  // Fees(base=2, slot=0, proof=1, lifetime=1). Both flat close prices and
  // the reserve already equal the model prices. Only the nonrefundable
  // opening charge and rent differ; a single funding input supplies them.
  pure val kernelOpenCharge = 34
  pure def ledger(st: State): { fees: int, total: int, extraFunding: int } = {
    val extra = if (st.life == Unopened) 0 else kernelOpenCharge + rentUntil(st.terms) - st.openedAt - openFee - rent
    { fees: st.fees + extra, total: st.total + extra, extraFunding: extra }
  }
  var accounts: { fees: int, total: int, extraFunding: int }

  action begin = all {
    s' = initial(false, false), input' = Genesis, refusal' = "", accounts' = ledger(initial(false, false)),
  }
  action apply(b: bool, msg: Message, reason: str): bool = {
    val event = { sideB: b, msg: msg }
    val r = transition(s, event)
    val actual = match r { | Accepted(_) => "" | Rejected(why) => why }
    val n = after(s, r)
    all { actual == reason, input' = Apply(event), refusal' = actual, s' = n, accounts' = ledger(n) }
  }
  action send(b: bool, msg: Message): bool = apply(b, msg, "")
  action at(n: int): bool = send(false, Mine(n - s.height))
  action sign(b: bool, own: int, owed: int): bool = send(b, SignStart(intent(s, own, owed, false)))
  action approve(b: bool, own: int, owed: int): bool = send(b, SignAgreed(consent(s, own, owed, false)))
  action settleContest = send(false, Contested(commitment(s)))
  action raise(b: bool, n: int): bool = send(b, Raise(answerFor(s, n)))
  action concede(b: bool): bool = send(b, Concede(answerFor(s, 0)))
  action file(b: bool, id: int): bool = send(b, evidence(id))
  action job(b: bool, id: int): bool = send(b, jobMsg(id, 1, s.height - 1, node, node))

  run oneBlockResponseReplayTest = begin
    .then(apply(false, openMsg({...times, w: 1}, offer(staked, true), offer(staked, false), false), "invalid terms or funding"))
    .expect(s.life == Unopened)

  run signedStartReplayTest = begin
    .then(send(false, proposal(0)))
    .then(send(false, cert(2)))
    .then(sign(false, 0, 0)).then(send(false, SubmitStart))
    .then(send(true, Observe)).then(at(s.t0 + 1)).then(raise(true, 2))
    .then(apply(true, Concede(answerFor(s, 0)), "turn ended"))
    .then(send(true, Exit({...answerFor(s, 0), owner: true})))
    .then(apply(false, Contested(commitment(s)), "contest not mature"))
    .then(at(s.t0 + s.terms.e)).then(settleContest)
    .expect(s.life == Closed and s.a.bill.proven == Set(Understate) and s.b.payout == NoDeleg)

  run neutralAnswersReplayTest = begin
    .then(send(false, proposal(0)))
    .then(send(true, cert(1))).then(send(false, cert(2)))
    .then(at(s.terms.horizon)).then(send(false, Expire))
    .then(raise(true, 2)).then(raise(false, 1))
    .then(at(s.t0 + s.terms.e)).then(settleContest)
    .expect(s.life == Closed and s.a.bill.debt == 2 and s.b.bill.debt == 1)

  run immediateAgreementReplayTest = begin
    .then(send(false, proposal(0)))
    .then(sign(true, 0, 0)).then(send(true, SubmitStart))
    .then(approve(true, 0, 1)).then(approve(false, 1, 0)).then(send(true, Agreed))
    .expect(s.life == Closed and s.height == s.t0 and s.a.how == Waived and s.a.bill.debt == 1)

  run staleAgreementReplayTest = begin
    .then(send(false, proposal(0)))
    .then(sign(false, 0, 0)).then(send(false, SubmitStart))
    .then(approve(false, 0, 0)).then(approve(true, 0, 0))
    .then(at(s.t0 + s.terms.w)).then(apply(false, Agreed, "contest mismatch"))
    .then(apply(true, Concede(answerFor(s, 0)), "turn ended"))
    .then(approve(false, 0, 0)).then(approve(true, 0, 0)).then(send(false, Agreed))
    .expect(s.life == Closed and s.b.bill.proven == Set(Miss))

  run evidenceReplayTest = begin
    .then(send(false, proposal(1))).then(at(2))
    .then(job(false, 0)).then(job(true, 0))
    .then(send(false, signedResult(0, 2))).then(file(false, 0))
    .then(apply(false, evidence(0), "already slashed"))
    .then(send(true, signedResult(0, 0))).then(send(true, signedResult(0, 1)))
    .then(send(true, Violate({ownJob: true, id: 0, equivocation: true})))
    .then(at(s.t0 + s.terms.w)).then(settleContest)
    .expect(s.life == Closed and s.a.bill.proven == Set(Miss, Violation) and s.a.bill.by.miss == 0 and s.b.slashed)

  run zeroDepositReplayTest = begin
    .then(send(false, proposal(3)))
    .then(apply(false, Expire, "expiry unavailable"))
    .then(at(s.terms.horizon)).then(send(false, Expire)).then(concede(false))
    .then(apply(false, Contested(commitment(s)), "contest not mature"))
    .then(at(s.t0 + s.terms.w)).then(settleContest)
    .expect(s.life == Closed and s.b.how == DefaultedAt and s.b.bill.forfeit == 0)
  run responderReraisesReplayTest = begin
    .then(send(false, proposal(0))).then(send(false, cert(1))).then(send(true, Persist(1)))
    .then(at(s.terms.horizon)).then(send(false, Expire)).then(raise(true, 1))
    .then(send(false, cert(2))).then(send(true, Persist(2))).then(raise(true, 2))
    .then(apply(true, Raise(answerFor(s, 2)), "invalid lane certificate"))
    .then(at(s.t0 + s.terms.e)).then(settleContest)
    .expect(s.b.submitted == 2 and s.b.resolutions == 1 and s.a.bill.debt == 2)

  run openerRaisesAfterSigningReplayTest = begin
    .then(send(false, proposal(0))).then(send(true, cert(1))).then(send(false, Persist(1)))
    .then(sign(false, 0, 1)).then(send(true, cert(2))).then(send(false, Persist(2)))
    .then(send(false, SubmitStart)).then(concede(true)).then(raise(false, 2))
    .then(at(s.t0 + s.terms.e)).then(settleContest)
    .expect(s.a.submitted == 2 and s.a.resolutions == 0 and s.b.bill.debt == 2)

  run raiseAfterConcessionReplayTest = begin
    .then(send(false, proposal(3))).then(send(false, cert(1))).then(send(false, cert(2)))
    .then(at(s.terms.horizon)).then(send(false, Expire)).then(concede(false)).then(concede(true))
    .then(apply(false, Contested(commitment(s)), "contest not mature"))
    .then(approve(false, 0, 0)).then(approve(true, 0, 0)).then(raise(true, 1))
    .then(apply(false, Agreed, "contest mismatch")).then(at(s.t0 + s.terms.w))
    .then(apply(true, Raise(answerFor(s, 2)), "turn ended")).then(settleContest)
    .expect(s.b.how == Conceded and s.b.resolutions == 1 and s.a.bill.debt == 1)
  run cappedUnderstatementReplayTest = begin
    .then(send(false, proposal(1))).then(at(2)).then(job(false, 0))
    .then(send(false, signedResult(0, 2))).then(send(false, cert(2)))
    .then(sign(false, 0, 0)).then(send(false, SubmitStart)).then(raise(true, 2))
    .then(file(false, 0)).then(at(s.t0 + s.terms.e))
    .then(apply(false, Contested(commitment(s)), "contest not mature"))
    .then(at(s.t0 + s.terms.w)).then(settleContest)
    .expect(s.a.bill.proven == Set(Violation, Understate) and s.a.bill.by.understate == 0 and s.a.bill.debt == 2)

  run lateExpiryReplayTest = begin
    .then(send(false, proposal(0))).then(at(permission.expiry + 1)).then(send(false, Expire))
    .then(apply(false, Contested(commitment(s)), "contest not mature"))
    .then(at(s.t0 + s.terms.e)).then(settleContest)
    .expect(s.t0 > permission.expiry and s.a.how == DefaultedAt and s.b.how == DefaultedAt)

  run sameBlockEvidenceReplayTest = begin
    .then(send(false, proposal(0))).then(at(2))
    .then(send(false, jobMsg(0, 1, s.height, node, node))).then(send(false, signedResult(0, 2)))
    .then(apply(false, evidence(0), "uncovered job"))
    .then(sign(true, 0, 0)).then(send(true, SubmitStart))
    .then(apply(false, evidence(0), "uncovered job"))
    .expect(not(s.a.slashed) and s.a.jobs.get(0).anchor == s.t0)

  run mixedFundingReplayTest = begin
    .then(apply(false, proposal(6), "invalid terms or funding"))
    .expect(s.life == Unopened)

  run differentScopesReplayTest = begin
    .then(apply(false, proposal(7), "invalid terms or funding"))
    .expect(s.life == Unopened)

  run unfundedOwnerDelegationReplayTest = {
    val a = offer({...emptyTerms, cap: 2}, true)
    val b = offer(emptyTerms, false)
    val req = openMsg({...times, e: 0, filing: 0}, a, {...b, funds: {...b.funds, auth: owner, payout: Plain}}, false)
    begin.then(apply(false, req, "invalid terms or funding")).expect(s.life == Unopened)
  }


  pure def openWith(a: Offer): Message = openMsg(times, a, offer(staked, false), false)
  pure def scoped(sc: Scope): Message = {
    val a = offer(staked, true)
    openWith({...a, funds: {...a.funds, payout: sc, coins: [coin(funded(staked, true), sc)]}})
  }
  pure def authOpen(auth: Auth): Message = {
    val a = offer(staked, true)
    openMsg(times, {...a, funds: {...a.funds, auth: auth}}, offer(staked, false), true)
  }
  pure def coinOpen(owned: bool, toSigner: bool): Message = {
    val a = offer(staked, true)
    val c = coin(funded(staked, true), Scoped(permission))
    openWith({...a, funds: {...a.funds, coins: [{...c, owned: owned, toSigner: toSigner}]}})
  }
  action refuseOpen(m: Message): bool = apply(false, m, "invalid terms or funding")
  action acceptOpen(m: Message): bool = send(false, m)
  action readyProof(b: bool, id: int): bool = job(b,id).then(send(b,signedResult(id,2)))
  action expired = at(s.terms.horizon).then(send(false,Expire))
  action finish = at(s.t0 + s.terms.e.max(s.terms.w)).then(settleContest)
  run bothSlashedBothDefaultedReplayTest = begin.then(acceptOpen(proposal(0))).then(at(2))
    .then(readyProof(false,0)).then(readyProof(true,0)).then(file(false,0)).then(at(s.height+1)).then(file(true,0)).then(finish)
    .expect(s.a.bill.proven == Set(Miss,Violation) and s.b.bill.proven == Set(Miss,Violation) and s.a.bill.remainder > 0 and s.b.bill.remainder > 0)
  run slotReplayTest = begin.then(refuseOpen(authOpen({...owner, ownSlot:false}))).expect(s.life == Unopened)
  run authorityReplayTest = begin.then(refuseOpen(authOpen({...node, signedOwner:true}))).expect(s.life == Unopened)
  run missingSignatureReplayTest = begin.then(refuseOpen(authOpen({...node, signed:false}))).expect(s.life == Unopened)
  run foreignOwnerReplayTest = begin.then(refuseOpen(coinOpen(false,true))).expect(s.life == Unopened)
  run otherDelegateReplayTest = begin.then(refuseOpen(coinOpen(true,false))).expect(s.life == Unopened)
  run plainDepositReplayTest = begin.then(refuseOpen(scoped(Plain))).expect(s.life == Unopened)
  run maxDepositReplayTest = begin.then(refuseOpen(scoped(Scoped({...permission,maxDeposit:2})))).expect(s.life == Unopened)
  run maxAwardReplayTest = begin.then(refuseOpen(scoped(Scoped({...permission,maxAward:0})))).expect(s.life == Unopened)
  run remainderIdentityReplayTest = begin.then(refuseOpen(scoped(Scoped({...permission,remainder:Outside(1)})))).expect(s.life == Unopened)
  run maxJobPriceReplayTest = begin.then(refuseOpen(scoped(Scoped({...permission,maxJobPrice:1})))).expect(s.life == Unopened)
  run expiredScopeReplayTest = begin.then(refuseOpen(scoped(Scoped({...permission,expiry:1})))).expect(s.life == Unopened)
  run rentBeyondScopeReplayTest = begin.then(refuseOpen(scoped(Scoped({...permission,expiry:times.horizon+times.e-1})))).expect(s.life == Unopened)
  run lifetimeReplayTest = {
    val a = offer(staked,true)
    val b = offer(staked,false)
    begin.then(refuseOpen(openMsg({...times,horizon:40},{...a,funds:{...a.funds,auth:owner}},{...b,funds:{...b.funds,auth:owner}},false))).expect(s.life == Unopened)
  }
  run penaltyLimitReplayTest = begin.then(refuseOpen(openWith(offer({...staked, penalty:{...staked.penalty, understate:4}},true)))).expect(s.life==Unopened)
  run emptyRecipientReplayTest = begin.then(refuseOpen(openWith(offer({...staked,dest:EmptyDest},true)))).expect(s.life==Unopened)
  run lateRecordOverflowReplayTest = begin.then(acceptOpen(proposal(0))).then(at(maxWord)).then(apply(false,Expire,"deadline overflow")).expect(s.kind==Absent)
  run zeroFilingStakedReplayTest = begin.then(acceptOpen(proposal(4))).expect(s.life==Live and s.terms.filing==0)
  run answerOrderAndTagsReplayTest = begin.then(acceptOpen(proposal(0))).then(send(false,cert(2))).then(send(true,cert(1))).then(send(false,cert(1))).then(expired)
    .then(apply(false,Raise({...answerFor(s,1),payerIsOther:false}),"invalid lane certificate"))
    .then(apply(false,Concede({...answerFor(s,0),signerIsMover:false}),"bad signature"))
    .then(raise(false,1)).then(raise(true,2))
    .then(apply(false,Concede({...answerFor(s,0),signerIsMover:false}),"turn ended")).then(finish)
    .expect(s.life==Closed and s.a.bill.debt==2 and s.b.bill.debt==1)
  run lateForeignAndWrongWorkerReplayTest = begin.then(acceptOpen(proposal(0))).then(at(2)).then(readyProof(false,2))
    .then(readyProof(false,0)).then(apply(true,Violate({ownJob:false,id:0,equivocation:false}),"uncovered job"))
    .then(apply(false,evidence(2),"invalid evidence")).then(sign(false,0,0)).then(send(false,SubmitStart)).then(at(s.t0+s.terms.e+1))
    .then(file(false,0)).then(settleContest).expect(s.a.slashed and s.life==Closed)
  run badJobSignatureReplayTest = begin.then(acceptOpen(proposal(0))).then(at(2))
    .then(send(false,jobMsg(0,1,1,{...node,ownSlot:false},node))).then(send(false,signedResult(0,2)))
    .then(apply(false,evidence(0),"bad signature")).expect(not(s.a.slashed))
  run ownerClassJobReplayTest = begin.then(acceptOpen(proposal(0))).then(at(2))
    .then(send(false,jobMsg(0,1,1,owner,node))).then(send(false,signedResult(0,2)))
    .then(apply(false,evidence(0),"bad signature")).expect(s.kind==Absent)
  run noViolationReplayTest = begin.then(acceptOpen(proposal(0))).then(at(2)).then(job(false,0)).then(send(false,signedResult(0,0)))
    .then(apply(false,evidence(0),"invalid evidence")).expect(s.kind==Absent)
  run differentlyRefreshedAgreementReplayTest = begin.then(acceptOpen(proposal(0)))
    .then(sign(false, 0, 0)).then(send(false, SubmitStart)).then(approve(false, 0, 0)).then(approve(true, 0, 0))
    .then(concede(true)).then(approve(false, 0, 0))
    .then(apply(false, Agreed, "agreement mismatch")).then(apply(true, Agreed, "contest mismatch"))
    .then(approve(true, 0, 0)).then(send(true, Agreed)).expect(s.life == Closed)
  run staleContestedReplayTest = begin.then(acceptOpen(proposal(0))).then(expired).then(concede(false)).then(at(s.t0+s.terms.e))
    .then(apply(false,Contested(3),"contest mismatch")).then(settleContest).expect(s.life==Closed)
  run ownerExitAfterSpeechReplayTest = begin.then(acceptOpen(proposal(0))).then(expired).then(concede(false))
    .then(send(false,Exit({...answerFor(s,0),owner:true}))).then(finish).expect(s.a.payout==NoDeleg and s.b.payout==Scoped(permission))
  run aliasStatementReplayTest = begin.then(acceptOpen(proposal(8))).then(expired)
    .then(apply(false,Concede({...answerFor(s,0),owner:false}),"bad signature")).then(send(false,Concede({...answerFor(s,0),owner:true})))
    .then(finish).expect(s.a.exited and s.a.payout==NoDeleg)
  run saturatedMissReplayTest = begin.then(acceptOpen(proposal(1))).then(at(2)).then(readyProof(false,0)).then(file(false,0))
    .then(finish).expect(s.a.bill.proven==Set(Violation,Miss) and s.a.bill.by.miss==0)
  pure val discountedOpen = openWith(offer({...uncovered, penalty:{understate:1, violation:2, miss:1}},true))
  run missBeforeProofReplayTest = begin.then(acceptOpen(discountedOpen)).then(expired).then(finish)
    .expect(s.a.bill.forfeit==1 and s.a.bill.proven==Set(Miss))
  run violationAfterMissReplayTest = begin.then(acceptOpen(discountedOpen)).then(at(2)).then(readyProof(false,0)).then(expired)
    .then(at(s.t0+s.terms.e)).then(file(false,0)).then(settleContest).expect(s.a.bill.proven==Set(Violation,Miss) and s.a.bill.by.miss==0 and s.a.bill.forfeit==2)
  run answeredDebtComparisonReplayTest = begin.then(acceptOpen(proposal(2))).then(send(false,cert(2)))
    .then(sign(false,0,0)).then(send(false,SubmitStart)).then(raise(true,2)).then(finish)
    .expect(s.a.bill.forfeit==2 and s.a.bill.proven==Set(Understate))
  run selfSlashDiscountReplayTest = begin.then(acceptOpen(proposal(2))).then(at(2)).then(readyProof(false,0)).then(file(false,0))
    .then(concede(false)).then(finish).expect(s.a.bill.forfeit==1 and s.a.offer.terms.penalty.understate==2)
}
