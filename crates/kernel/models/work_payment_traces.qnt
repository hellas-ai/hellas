// Deterministic ITF schedules for the Rust payment and stake replay.
module work_payment_traces {
  import work_payment.* from "./work_payment"
  import lease_scope.* from "./lease_scope"

  type Input =
    | Init
    | OpenBond({ route: Route, horizon: int })
    | OpenPayment({ id: int, terms: Terms })
    | DelegateFunding(Scope)
    | OpenScopedBond({ route: Route, horizon: int, scope: Scope })
    | OpenDelegatedPayment({ id: int, terms: Terms })
    | Authorize({ id: int, nonce: int })
    | SignResult(SignedResult)
    | Certify({ id: int, amount: int })
    | Start({ id: int, opener: Role, amount: int })
    | Respond({ id: int, role: Role, startId: int, amount: int })
    | Freeze({ id: int, clientSigned: bool, providerSigned: bool, earned: int })
    | Adjudicate({ id: int, startId: int, scalar: int })
    | Violate({ witness: Witness, route: Route })
    | Recover
    | Tick(int)

  var lastInput: Input
  var accepted: bool

  action record(input: Input, accept: bool): bool = all {
    lastInput' = input,
    accepted' = accept,
  }

  action begin(honest: bool): bool = all {
    initialize(honest),
    record(Init, true),
  }

  action putBond(route: Route): bool = all {
    openBond(route, 6),
    record(OpenBond({ route: route, horizon: 6 }), true),
  }

  action putPayment(id: int, terms: Terms, accept: bool): bool = all {
    if (accept) openPayment(id, terms) else all { not(canOpen(id, terms)), s' = s },
    record(OpenPayment({ id: id, terms: terms }), accept),
  }

  action delegateStake(scope: Scope): bool = all {
    delegateFunding(scope),
    record(DelegateFunding(scope), true),
  }

  action putScopedBond(scope: Scope, accept: bool): bool = {
    val route = { ...ClientRoute, awardTo: ProviderSink, remainderTo: ProviderSink }
    all {
      if (accept) openScopedBond(route, 6, scope)
      else all { not(coversScope(s.fundingScope, scope)), s' = s },
      record(OpenScopedBond({ route: route, horizon: 6, scope: scope }), accept),
    }
  }

  action putDelegated(id: int, terms: Terms, accept: bool): bool = all {
    if (accept) openAuthorizedPayment(id, terms, Delegate)
    else all { not(canOpenByDelegate(id, terms)), s' = s },
    record(OpenDelegatedPayment({ id: id, terms: terms }), accept),
  }

  action job(id: int, nonce: int): bool = all {
    authorizeJob(id, nonce),
    record(Authorize({ id: id, nonce: nonce }), true),
  }

  action result(id: int, nonce: int, body: Result): bool = all {
    signResult(id, nonce, body),
    record(SignResult(signed(id, nonce, body)), true),
  }

  action certificate(id: int, amount: int): bool = all {
    certify(id, amount),
    record(Certify({ id: id, amount: amount }), true),
  }

  action contest(id: int, opener: Role, amount: int, accept: bool): bool = all {
    if (accept) start(id, opener, amount) else all { not(canStart(id, opener, amount)), s' = s },
    record(Start({ id: id, opener: opener, amount: amount }), accept),
  }

  action answer(id: int, role: Role, startId: int, amount: int, accept: bool): bool = all {
    if (accept) respond(id, role, startId, amount)
    else all { not(canRespond(id, role, startId, amount)), s' = s },
    record(Respond({ id: id, role: role, startId: startId, amount: amount }), accept),
  }

  action mutual(id: int, clientSigned: bool, providerSigned: bool, earned: int, accept: bool): bool = all {
    if (accept) freeze(id, clientSigned, providerSigned, earned)
    else all { not(canFreeze(id, clientSigned, providerSigned, earned)), s' = s },
    record(Freeze({ id: id, clientSigned: clientSigned, providerSigned: providerSigned, earned: earned }), accept),
  }

  action finish(id: int, scalar: int, accept: bool): bool = {
    val current = s.payments.get(id).contest
    val expected = { ...current, scalar: scalar }
    all {
      if (accept) adjudicate(id, expected) else all { not(canAdjudicate(id, expected)), s' = s },
      record(Adjudicate({ id: id, startId: current.startId, scalar: scalar }), accept),
    }
  }

  action slash(witness: Witness, route: Route, accept: bool): bool = all {
    if (accept) violate(witness, route) else all { not(canViolate(witness, route)), s' = s },
    record(Violate({ witness: witness, route: route }), accept),
  }

  action returnStake(accept: bool): bool = all {
    if (accept) recover else all { not(canRecover), s' = s },
    record(Recover, accept),
  }

  action advance(delta: int): bool = all {
    tick(delta),
    record(Tick(delta), true),
  }

  pure val UnbondedShort = termsFor(false, 2, 6, 0, ShortMargins)
  pure val UnbondedLong = termsFor(false, 3, 7, 0, LongMargins)
  pure val Bonded = termsFor(true, 2, 6, 2, ShortMargins)

  run cleanFreezeReplayTest =
    begin(true)
      .then(putPayment(1, UnbondedShort, true))
      .then(mutual(1, true, true, 4, true))

  run onTimeResponseReplayTest =
    begin(true)
      .then(putPayment(1, UnbondedLong, true))
      .then(job(1, 1))
      .then(result(1, 1, Finished))
      .then(certificate(1, 2))
      .then(contest(1, Client, 0, true))
      .then(contest(1, Provider, 0, false))
      .then(advance(2))
      .then(finish(1, 0, false))
      .then(answer(1, Provider, 0, 2, false))
      .then(answer(1, Stranger, 11, 2, false))
      .then(answer(1, Provider, 11, 2, true))
      .then(answer(1, Provider, 11, 2, false))
      .then(finish(1, 0, false))
      .then(mutual(1, true, true, 1, false))
      .then(mutual(1, true, true, 2, true))

  run deadlineBoundaryReplayTest =
    begin(true)
      .then(putPayment(1, UnbondedShort, true))
      .then(job(1, 1))
      .then(result(1, 1, Finished))
      .then(certificate(1, 2))
      .then(contest(1, Provider, 0, true))
      .then(advance(2))
      .then(answer(1, Provider, 11, 2, false))
      .then(finish(1, 0, true))

  run providerRaisedReplayTest =
    begin(true)
      .then(putPayment(1, UnbondedLong, true))
      .then(job(1, 1))
      .then(result(1, 1, Finished))
      .then(certificate(1, 1))
      .then(contest(1, Provider, 1, true))
      .then(answer(1, Provider, 11, 1, false))
      .then(certificate(1, 2))
      .then(answer(1, Provider, 11, 2, true))
      .then(finish(1, 2, true))

  run admissionBoundaryReplayTest =
    begin(true)
      .then(advance(0))
      .then(putPayment(1, UnbondedShort, false))
      .then(putPayment(1, termsFor(false, 2, 7, 0, ShortMargins), true))
      .then(job(1, 1))
      .then(result(1, 1, Finished))
      .then(certificate(1, 2))
      .then(contest(1, Client, 2, true))
      .then(advance(2))
      .then(finish(1, 2, true))

  run freezeBeforeResponseReplayTest =
    begin(true)
      .then(putPayment(1, UnbondedShort, true))
      .then(contest(1, Client, 0, true))
      .then(mutual(1, true, false, 2, false))
      .then(mutual(1, true, true, 2, true))

  run equivocationThenPaymentReplayTest =
    begin(false)
      .then(putBond(ProviderRoute))
      .then(putPayment(1, Bonded, true))
      .then(putPayment(2, Bonded, false))
      .then(putPayment(2, UnbondedShort, true))
      .then(job(1, 1))
      .then(job(1, 2))
      .then(job(2, 1))
      .then(result(1, 1, Finished))
      .then(result(1, 1, OtherFinish))
      .then(result(1, 2, OtherFinish))
      .then(result(2, 1, OtherFinish))
      .then(slash({ ...DoubleResult, second: signed(1, 1, Finished) }, ProviderRoute, false))
      .then(slash({ ...DoubleResult, second: signed(1, 2, OtherFinish) }, ProviderRoute, false))
      .then(slash({ ...DoubleResult, second: signed(2, 1, OtherFinish) }, ProviderRoute, false))
      .then(slash({ ...DoubleResult, kind: ReservedCatena }, ProviderRoute, false))
      .then(slash(DoubleResult, { ...ProviderRoute, awardTo: ProviderSink }, false))
      .then(certificate(1, 2))
      .then(contest(1, Client, 0, true))
      .then(answer(1, Provider, 11, 2, true))
      .then(slash(DoubleResult, ProviderRoute, true))
      .then(slash(DoubleResult, ProviderRoute, false))
      .then(returnStake(false))
      .then(finish(1, 2, true))

  run paymentThenTermsViolationReplayTest =
    begin(false)
      .then(putBond(ClientRoute))
      .then(putPayment(1, Bonded, true))
      .then(job(1, 1))
      .then(result(1, 1, Finished))
      .then(result(1, 1, Nonconforming))
      .then(slash({ ...BadTerms, first: signed(1, 1, Finished) }, ClientRoute, false))
      .then(mutual(1, true, true, 0, true))
      .then(advance(0)).then(advance(0)).then(advance(0))
      .then(advance(0)).then(advance(0)).then(advance(0))
      .then(returnStake(false))
      .then(slash(BadTerms, ClientRoute, true))

  run recoveryAtCutoffReplayTest =
    begin(false)
      .then(putBond(OtherRoute))
      .then(putPayment(1, Bonded, true))
      .then(job(1, 1))
      .then(result(1, 1, Nonconforming))
      .then(advance(0)).then(advance(0)).then(advance(0))
      .then(advance(0)).then(advance(0)).then(advance(0))
      .then(returnStake(false))
      .then(advance(0))
      .then(slash(BadTerms, OtherRoute, false))
      .then(returnStake(true))
      .then(returnStake(false))
      .then(mutual(1, true, true, 0, true))

  run zeroStakeAndLateCertificateReplayTest =
    begin(false)
      .then(putPayment(1, UnbondedLong, true))
      .then(job(1, 1))
      .then(result(1, 1, Finished))
      .then(result(1, 1, OtherFinish))
      .then(slash(DoubleResult, ProviderRoute, false))
      .then(certificate(1, 1))
      .then(contest(1, Client, 0, true))
      .then(answer(1, Provider, 11, 1, true))
      .then(certificate(1, 2))
      .then(answer(1, Provider, 11, 2, false))
      .then(finish(1, 1, true))

  run closedPaymentRetainsLeaseReplayTest =
    begin(true)
      .then(putBond(ProviderRoute))
      .then(putPayment(1, Bonded, true))
      .then(mutual(1, true, true, 0, true))
      .then(putPayment(2, Bonded, false))

  run unleasedStakeRecoveryReplayTest =
    begin(true)
      .then(putBond(ProviderRoute))
      .then(returnStake(true))
      .then(putPayment(1, Bonded, false))

  run unrelatedTermsViolationReplayTest =
    begin(false)
      .then(putBond(ClientRoute))
      .then(putPayment(1, Bonded, true))
      .then(putPayment(2, UnbondedShort, true))
      .then(job(1, 1))
      .then(job(1, 2))
      .then(job(2, 1))
      .then(result(1, 2, Nonconforming))
      .then(result(2, 1, Nonconforming))
      .then(slash({ ...BadTerms, first: signed(1, 2, Nonconforming) }, ClientRoute, false))
      .then(slash({ ...BadTerms, first: signed(2, 1, Nonconforming) }, ClientRoute, false))

  run finishedAndFailedEquivocationReplayTest =
    begin(false)
      .then(putBond(ProviderRoute))
      .then(putPayment(1, Bonded, true))
      .then(job(1, 1))
      .then(result(1, 1, Finished))
      .then(result(1, 1, Failed))
      .then(advance(1))
      .then(advance(2))
      .then(slash({ ...DoubleResult, second: signed(1, 1, Failed) }, ProviderRoute, true))

  run delegatedLeaseScopeAbsentReplayTest =
    begin(true)
      .then(delegateStake(Plain))
      .then(putScopedBond(AdequateScope, false))
      .then(putScopedBond(Plain, true))
      .then(putDelegated(1, Bonded, false))
      .then(putPayment(1, Bonded, true))
      .expect(leaseAuthorized and leaseExclusive)

  run delegatedLeaseScopeExpiredReplayTest =
    begin(true)
      .then(delegateStake(ExpiredScope))
      .then(putScopedBond(ExpiredScope, true))
      .then(putDelegated(1, Bonded, false))
      .expect(leaseAuthorized and leaseExclusive)

  run delegatedLeasePriceExceededReplayTest =
    begin(true)
      .then(delegateStake(LowScope))
      .then(putScopedBond(AdequateScope, false))
      .then(putScopedBond(LowScope, true))
      .then(putDelegated(1, Bonded, false))
      .expect(leaseAuthorized and leaseExclusive)

  run delegatedLeaseCutoffExceededReplayTest =
    begin(true)
      .then(delegateStake(ShortScope))
      .then(putScopedBond(AdequateScope, false))
      .then(putScopedBond(ShortScope, true))
      .then(putDelegated(1, Bonded, false))
      .expect(leaseAuthorized and leaseExclusive)

  run delegatedLeaseScopeLapseReplayTest =
    begin(true)
      .then(delegateStake(WideScope))
      .then(putScopedBond(AdequateScope, true))
      .then(putDelegated(1, Bonded, true))
      .then(putDelegated(2, Bonded, false))
      .then(mutual(1, true, true, 4, true))
      .then(advance(1)).then(advance(1)).then(advance(1))
      .then(advance(1)).then(advance(1)).then(advance(1))
      .then(returnStake(false))
      .then(advance(1))
      .expect(s.height == 8 and s.bond.lease == 1 and leaseAuthorized and leaseExclusive)
      .then(returnStake(true))
      .expect(s.bond.lease == 0 and leaseAuthorized and leaseExclusive)
}
