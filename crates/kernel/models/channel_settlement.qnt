module channel_settlement {
  import deposit_scope. * from "./deposit_scope"
  type Fault = Understate | Violation | Miss
  type Penalties = { understate: int, violation: int, miss: int }
  type SideTerms = { cap: int, deposit: int, penalty: Penalties, jobPriceMax: int, award: int, dest: Dest }
  type Snapshot = { height: int, unresolved: bool, timelyResolution: bool, opener: bool, floor: int, claim: int, finalLane: int, slashed: bool, defaulted: bool, exit: bool }
  type Bill = { debt: int, forfeit: int, by: Penalties, proven: Set[Fault], toOther: int, remainder: int, dest: Dest, capLeft: int, depositLeft: int, keep: int }

  pure def max(a: int, b: int): int = if (a > b) a else b
  pure def min(a: int, b: int): int = if (a < b) a else b
  pure def bit(b: bool): int = if (b) 1 else 0
  pure val faults = Set(Understate, Violation, Miss)
  pure val noPenalty: Penalties = {understate: 0, violation: 0, miss: 0}
  pure val emptyTerms: SideTerms = {cap: 0, deposit: 0, penalty: noPenalty, jobPriceMax: 0, award: 0, dest: EmptyDest}
  pure val noSnapshot: Snapshot = {height: 0, unresolved: false, timelyResolution: false, opener: false, floor: 0, claim: 0, finalLane: 0, slashed: false, defaulted: false, exit: false}
  pure val noBill: Bill = {debt: 0, forfeit: 0, by: noPenalty, proven: Set(), toOther: 0, remainder: 0, dest: EmptyDest, capLeft: 0, depositLeft: 0, keep: 0}
  pure def locked(t: SideTerms): int = t.cap + t.deposit
  pure def covered(t: SideTerms): bool = t.penalty.violation + max(t.penalty.understate, t.penalty.miss) <= t.deposit
    and (t.penalty.violation == 0 or t.penalty.violation >= t.penalty.understate)
  pure def amount(p: Penalties, k: Fault): int = match k { | Understate => p.understate | Violation => p.violation | Miss => p.miss }
  pure def sumFaults(t: SideTerms, f: Set[Fault]): int = f.fold(0, (n, k) => n + amount(t.penalty, k))
  pure def proven(o: Snapshot): Set[Fault] =
    faults.filter(k => match k { | Violation => o.slashed | Understate => o.opener and o.floor > o.claim | Miss => o.defaulted })
  pure def assess(t: SideTerms, debt: int, f: Set[Fault]): Bill = {
    val p = t.penalty
    val v = if (f.contains(Violation)) p.violation else 0
    val u = if (f.contains(Understate)) p.understate else 0
    val m = if (f.contains(Miss)) p.miss else 0
    val byU = min(t.deposit - v, u)
    val byM = min(t.deposit - v - byU, m)
    // This equals min(deposit, v+u+m) without overflowing the word.
    val lost = v + byU + byM
    val award = min(lost, t.award)
    val capLeft = t.cap - debt
    val depositLeft = t.deposit - lost
    {debt: debt, forfeit: lost, by: {violation: v, understate: byU, miss: byM}, proven: f,
     toOther: award, remainder: lost - award, dest: t.dest, capLeft: capLeft, depositLeft: depositLeft, keep: capLeft + depositLeft}
  }
  pure def charges(t: SideTerms, o: Snapshot): Bill = assess(t, o.finalLane, proven(o))
}
