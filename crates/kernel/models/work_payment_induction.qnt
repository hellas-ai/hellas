// Induction harness. The base case uses work_payment.init. The step case
// starts from arbitrary states satisfying the candidate and uses work_payment.step.
module work_payment_induction {
  import work_payment.* from "./work_payment"
  import lease_scope.* from "./lease_scope"

  pure def boundedPayments(payments: int -> Payment): bool =
    payments.keys() == Channels and Channels.forall(id => {
      val p = payments.get(id)
      all {
        Set(Unopened, Live, Closed).contains(p.life),
        p.jobs.keys() == Nonces,
        p.certificates.subseteq(ClaimAmounts),
        p.contest.knownAtResponse.subseteq(ClaimAmounts),
        Nonces.forall(nonce => p.jobs.get(nonce).results.subseteq(Results)),
      }
    })

  pure def candidateHolds(state: State): bool = all {
    boundedPayments(state.payments),
    state.previousScalar.keys() == Channels,
    Set(BondUnopened, BondLive, Slashed, Recovered).contains(state.bond.life),
    Set(0, 1, 2).contains(state.bond.coveredChannel),
    match state.frame {
      | StakeDisposition(payments) => boundedPayments(payments)
      | _ => true
    },
    valueConservedIn(state),
    leaseExclusiveIn(state),
    leaseAuthorizedIn(state),
    stakeConsumedOnceIn(state),
    oneContestAndResponseIn(state),
    scalarMonotoneIn(state),
    validRoute(state.bond.route),
    implies(state.bond.life == BondUnopened, state.bond.coveredChannel == 0
      and state.bond.scope == Plain and state.bond.fees == 0),
    implies(state.bond.life == BondLive, state.bond.providerCoins == 0),
    implies(state.bond.life == BondUnopened or state.bond.life == BondLive,
      state.bond.clientAwardCoins == 0 and state.bond.remainderCoins == 0),
    Channels.forall(id => {
      val p = state.payments.get(id)
      all {
        implies(p.life == Unopened, not(p.terms.bonded) and p.contest == EmptyContest),
        implies(p.life == Live, 0 <= p.contest.scalar and p.contest.scalar <= Capacity),
        implies(p.life != Closed and p.contest.starts == 0, p.contest.scalar == 0),
      }
    }),
  }

  val inductionCandidate = candidateHolds(s)

  // Published Result tags bound the largest set in State to four elements.
  // The candidate fixes map keys. Integer fields, including clocks, are unbounded.
  action inductionInit = {
    nondet candidate: State = apalache::generate(4)
    all { s' = candidate, candidateHolds(candidate) }
  }
}
