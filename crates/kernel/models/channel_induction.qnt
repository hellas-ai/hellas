// The initializer fixes the finite work-ID domain. All integer fields are symbolic.
module channel_induction {
  import channel. * from "./channel"
  import channel_settlement. * from "./channel_settlement"
  import deposit_scope. * from "./deposit_scope"

  // Facts about the original state representation used by the solver. The
  // base and closure checks below use the unrestricted transition relation.
  pure def endpoint(s: State, x: Side, y: Side): bool = all {
    Set(NoTurn, Unresolved, Responded, Conceded, DefaultedAt, Waived).contains(x.how),
    x.jobs.keys() == ids, ids.contains(x.witness), x.lane >= 0, x.lane <= x.offer.terms.cap,
    x.lane >= x.previous, x.resolutions >= 0, x.dispositions >= 0,
    oneStatement(s, x), x.how != NoTurn implies x.issued == s.t0 and x.deadline == s.t0 + s.terms.w,
    x.opener implies s.kind == SignedStart and x.how == NoTurn,
    x.slashed implies s.kind != Absent and proof(s, x),
    x.intent.present implies x.frozenThrough >= x.intent.through,
    x.honest and x.intent.present implies x.intent.owed == x.startKnown,
    x.honest and x.intent.present and s.height <= x.intent.through implies x.signed.forall(n => n <= x.intent.own),
    x.honest and x.opener implies x.signed.forall(n => n <= x.claim) and x.lane <= x.claim,
    x.honest implies not(x.slashed),
    x.honest and (x.opener or x.how == Responded or x.how == Conceded) implies x.knownAtSpeech <= y.lane,
    ids.forall(id => {
      val j = x.jobs.get(id)
      (x.honest implies j.results.subseteq(Set(0, 1)) and j.results.size() <= 1) and
      (j.conforming implies j.present and local(id) and jobTerms(s, j, x) and j.anchor < s.height and (s.kind == Absent or j.anchor < s.t0))
    }),
    s.kind == Absent implies x.lane == 0 and x.how == NoTurn and not(x.opener),
  }
  pure def ledger(s: State, x: Side, y: Side): bool = {
    val o = x.outcome
    val t = x.offer.terms
    val fee = if (s.agreed) agreedFee else contestedFee
    if (s.life != Closed) all {x.bill == noBill, x.outcome == noSnapshot, x.paid == 0, x.dispositions == 0, x.how != DefaultedAt, x.how != Waived}
    else all {
      x.payout == (if (o.exit) NoDeleg else x.offer.funds.payout),
      o.timelyResolution == (Set(Responded, Conceded).contains(x.how) and x.resolvedAt < x.deadline),
      x.bill == charges(t, o), o.finalLane >= o.floor, o.finalLane <= t.cap,
      o.floor == x.lane, o.opener == x.opener, o.claim == x.claim, o.slashed == x.slashed,
      o.defaulted == (x.how == DefaultedAt), o.defaulted == (o.unresolved and o.height >= x.deadline),
      not(o.opener and o.defaulted), x.dispositions == bit(o.slashed),
      o.defaulted implies x.resolvedAt == x.deadline,
      x.paid == x.bill.keep + y.bill.debt + y.bill.toOther + (if (x.offer.feePayer) reserve - fee else 0),
    }
  }
  pure def contract(s: State, x: Side, y: Side): bool = {
    val atOpen = {...s, height: s.openedAt}
    termsOK(x.offer.terms, y.offer.terms) and fundsOK(atOpen, s.terms, x.offer)
      and (s.life != Unopened implies s.total == funded(x.offer.terms, x.offer.feePayer) + funded(y.offer.terms, y.offer.feePayer))
  }
  pure def candidate(st: State): bool = all {
      Set(Unopened, Live, Closed).contains(st.life), Set(Absent, SignedStart, Expiry, Evidence).contains(st.kind),
      st.height >= 1, st.height <= maxWord, st.openedAt <= st.height,
      st.life == Unopened implies st == {...initial(st.a.honest, st.b.honest), height: st.height},
      st.settlements == bit(st.life == Closed),
      st.kind != Absent implies st.t0 <= st.height and st.t0 + max(st.terms.e, st.terms.w) <= maxWord,
      st.terms.w > 0, st.terms.admission > 0, st.terms.dispatch > 0, st.terms.delivery > 0, st.terms.grace > 0,
      st.life != Unopened implies all {
        st.a.offer.feePayer != st.b.offer.feePayer, contract(st, st.a, st.b), contract(st, st.b, st.a),
        st.fees == openFee + rent + (if (st.life == Closed) (if (st.agreed) agreedFee else contestedFee) else 0),
        st.a.offer.terms.penalty.violation + st.b.offer.terms.penalty.violation > 0 implies st.terms.e >= span(st.terms) + st.terms.filing,
      },
      endpoint(st, st.a, st.b), endpoint(st, st.b, st.a), ledger(st, st.a, st.b), ledger(st, st.b, st.a),
    }
  val inductionCandidate = candidate(s) and valueConserved and potsSolvent and oneDisposition and lanesMonotone and oneContestOneStatement
  action inductionInit = {
    nondet pre: State = apalache::generate(4)
    all {s' = pre, symmetric' = true, stopped' = true, candidate(pre)}
  }
}
