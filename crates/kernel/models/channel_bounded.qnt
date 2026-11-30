module channel_bounded {
  import channel.* from "./channel"
  import channel_induction.* from "./channel_induction"

  // The concrete trace takes the production steps. The state used by the
  // pointwise invariants is a universally chosen observer. At every depth
  // we check all observers in the concrete lifecycle phase. The induction
  // gate proves the shape eligible for observation at every reachable state,
  // so choosing that very state always detects a violation. The collection
  // bound covers four work IDs, three certificate/result values and two coins.
  // Mirror and halt are read directly from the concrete transition.
  var trace: State
  var first: bool

  action boundedInit = {
    nondet a = Bool.oneOf()
    nondet b = Bool.oneOf()
    nondet observer: State = apalache::generate(4)
    all { trace' = initial(a,b), first' = true, s' = observer, candidate(observer), symmetric' = true, stopped' = true }
  }
  action extendTrace(e: Event): bool = {
    val n = checkedTransition(trace,e)
    all { trace' = n.state, first' = false, s' = s, symmetric' = n.symmetric, stopped' = n.stopped }
  }
  action boundedStep = drive(trace,extendTrace)
  // At depth zero check all observers. Their facts stay fixed throughout the trace.
  val observe = first or trace.life == s.life

}
