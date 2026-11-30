// Owner reshapes and payout identities for Basic and cap-only paid channels.
// An owner delegates to either of two nodes. The second side has no funding.
// Paid contests and deposit bounds are exercised by channel_traces.qnt.
module delegation {
  import deposit_scope.* from "./deposit_scope"
  // ---------------------------------------------------------------------
  // Vocabulary
  // ---------------------------------------------------------------------

  // `NoKey` is the absent delegate. Every other value is a settlement key.
  type Key =
    | O
    | N
    | N2
    | T
    | NoKey

  type Authority =
    | Owner
    | Signer

  // The closed coin universe. `DelN` / `DelN2` are the outputs of the two
  // delegating reshapes of `GenO`; `Swept` is `DelN` reshaped back to the
  // owner undelegated; `BasicOut` / `PaidOut` are the payouts of the one
  // edge of each shape.
  type Coin =
    | GenO
    | DelN
    | DelN2
    | Swept
    | BasicOut
    | PaidOut

  type Shape =
    | Basic
    | Paid

  type Reshape =
    | DelegateToN
    | DelegateToN2
    | SweepN

  type Proof =
    | Mutual
    | Timeout
    | Agreed

  type CoinState = { owner: Key, delegate: Key, scope: Scope, value: int }

  // One edge: its shape, the coin that funded it, the maker's committed
  // payout delegate, which of the maker's keys authorized the open, and
  // the delegate the funding coin carried.
  type EdgeState = {
    shape: Shape,
    coin: Coin,
    payoutDelegate: Key,
    makerAuth: Authority,
    fundedDelegate: Key,
    scope: Scope,
    value: int,
  }

  type Input =
    | NoInput
    | ReshapeInput({ reshape: Reshape, signer: Key })
    | RejectedReshapeInput({ reshape: Reshape, signer: Key })
    | OpenInput({ shape: Shape, coin: Coin, payoutDelegate: Key, makerAuth: Authority })
    | RejectedOpenInput({ shape: Shape, coin: Coin, payoutDelegate: Key, makerAuth: Authority })
    | CloseInput({ proof: Proof, makerAuth: Authority, payOwner: Key, payDelegate: Key })
    | RejectedCloseInput({ proof: Proof, makerAuth: Authority, payOwner: Key, payDelegate: Key })
    | TickInput

  type Event =
    | NoEvent
    | CoinsReshapedEvent(Reshape)
    | EdgeOpenedEvent(Shape)
    | EdgeClosedEvent(Shape)

  pure val Scopes = Set(Plain,
    Scoped({ maxDeposit: 2, maxAward: 1, remainder: Outside(0), maxJobPrice: 3, expiry: 1 }),
    Scoped({ maxDeposit: 2, maxAward: 1, remainder: Outside(0), maxJobPrice: 3, expiry: 3 }),
    Scoped({ maxDeposit: 2, maxAward: 1, remainder: Outside(0), maxJobPrice: 4, expiry: 3 }),
    Scoped({ maxDeposit: 2, maxAward: 1, remainder: Outside(0), maxJobPrice: 3, expiry: 4 }))
  pure val AllKeys = Set(O, N, N2, T, NoKey)
  pure val AllCoins = Set(GenO, DelN, DelN2, Swept, BasicOut, PaidOut)
  pure val AllShapes = Set(Basic, Paid)
  pure val AllReshapes = Set(DelegateToN, DelegateToN2, SweepN)
  pure val AllProofs = Set(Mutual, Timeout, Agreed)
  pure val AllAuthorities = Set(Owner, Signer)
  // The payout delegates a maker may commit in this model.
  pure val PayoutDelegates = Set(NoKey, N, N2)
  pure val Owners = Set(O, T)

  pure val Total = 10
  pure val TimeoutHeight = 2

  pure val NoEdge: EdgeState = {
    shape: Basic,
    coin: GenO,
    payoutDelegate: NoKey,
    makerAuth: Owner,
    fundedDelegate: NoKey,
    scope: Plain,
    value: 0,
  }

  pure val Dead: CoinState = { owner: NoKey, delegate: NoKey, scope: Plain, value: 0 }

  pure def reshapeInput(r: Reshape): Coin =
    match r {
      | DelegateToN => GenO
      | DelegateToN2 => GenO
      | SweepN => DelN
    }

  pure def reshapeOutput(r: Reshape): Coin =
    match r {
      | DelegateToN => DelN
      | DelegateToN2 => DelN2
      | SweepN => Swept
    }

  // Every reshape here keeps the value with the owner and moves only the
  // delegate.
  pure def reshapeDelegate(r: Reshape): Key =
    match r {
      | DelegateToN => N
      | DelegateToN2 => N2
      | SweepN => NoKey
    }

  pure def output(s: Shape): Coin =
    match s {
      | Basic => BasicOut
      | Paid => PaidOut
    }

  // The payout delegate a close issues: none when the owner signed it,
  // the committed one otherwise.
  pure def issuedDelegate(e: EdgeState, ownerSigned: bool): Key =
    if (ownerSigned) NoKey else e.payoutDelegate

  pure def issuedScope(e: EdgeState, ownerSigned: bool): Scope =
    if (ownerSigned) Plain else e.scope

  // ---------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------

  var coins: Coin -> CoinState
  var liveCoins: Set[Coin]
  var edge: EdgeState
  var edgeLive: bool
  var opened: Set[Shape]
  // The record of each shape's closed edge, and whether its close was
  // owner-signed: the payout it issued is derived from both.
  var closedEdge: Shape -> EdgeState
  var closedOwnerSigned: Shape -> bool
  var height: int
  var lastInput: Input
  var lastEvent: Event

  // ---------------------------------------------------------------------
  // Preconditions: the kernel's rules, abstracted
  // ---------------------------------------------------------------------

  // O2: the input exists, the owner signs, the output is fresh.
  def canReshape(r: Reshape, signer: Key): bool =
    liveCoins.contains(reshapeInput(r))
      and signer == coins.get(reshapeInput(r)).owner
      and not(liveCoins.contains(reshapeOutput(r)))

  // F1–F3 for the maker; the taker is `T`, zero-funded and owner-signed.
  def canOpenScoped(s: Shape, c: Coin, pd: Key, auth: Authority, scope: Scope): bool =
    not(edgeLive)
      and not(opened.contains(s))
      and height < TimeoutHeight
      and liveCoins.contains(c)
      // F1: the funding coin is the maker's owner's.
      and coins.get(c).owner == O
      and (scope == Plain or (s == Paid and pd != NoKey))
      // F3: a basic open is owner-signed on both sides.
      and (s == Basic implies auth == Owner)
      // F2: a delegate funds only from its own coin and pays only itself
      // or nobody.
      and (auth == Signer implies
        (coins.get(c).delegate == N and (pd == NoKey or (pd == N and scope == coins.get(c).scope))))

  def canOpen(s: Shape, c: Coin, pd: Key, auth: Authority): bool =
    canOpenScoped(s, c, pd, auth, Plain)

  // C2 and C3′: the one payout lands exactly at the committed
  // destination, undelegated when the owner signed the close.
  def canClose(p: Proof, auth: Authority, payOwner: Key, payDelegate: Key): bool =
    val ownerSigned = (p == Mutual or p == Agreed) and auth == Owner
    edgeLive
      and (match edge.shape {
        | Basic =>
          (p == Mutual and height < TimeoutHeight)
            or (p == Timeout and height >= TimeoutHeight)
        | Paid => p == Agreed
      })
      and payOwner == O
      and payDelegate == issuedDelegate(edge, ownerSigned)
      and not(liveCoins.contains(output(edge.shape)))

  // ---------------------------------------------------------------------
  // Actions
  // ---------------------------------------------------------------------

  action init = all {
    coins' = AllCoins.mapBy(c =>
      if (c == GenO) { owner: O, delegate: NoKey, scope: Plain, value: Total } else Dead
    ),
    liveCoins' = Set(GenO),
    edge' = NoEdge,
    edgeLive' = false,
    opened' = Set(),
    closedEdge' = AllShapes.mapBy(_ => NoEdge),
    closedOwnerSigned' = AllShapes.mapBy(_ => false),
    height' = 1,
    lastInput' = NoInput,
    lastEvent' = NoEvent,
  }

  action reshapeScoped(r: Reshape, signer: Key, scope: Scope): bool = all {
    canReshape(r, signer),
    scope == Plain or reshapeDelegate(r) != NoKey,
    coins' = coins.set(
      reshapeOutput(r),
      {
        owner: coins.get(reshapeInput(r)).owner,
        delegate: reshapeDelegate(r),
        scope: scope,
        value: coins.get(reshapeInput(r)).value,
      }
    ),
    liveCoins' = liveCoins.exclude(Set(reshapeInput(r))).union(Set(reshapeOutput(r))),
    edge' = edge,
    edgeLive' = edgeLive,
    opened' = opened,
    closedEdge' = closedEdge,
    closedOwnerSigned' = closedOwnerSigned,
    height' = height,
    lastInput' = ReshapeInput({ reshape: r, signer: signer }),
    lastEvent' = CoinsReshapedEvent(r),
  }

  action rejectReshape(r: Reshape, signer: Key): bool = all {
    not(canReshape(r, signer)),
    coins' = coins,
    liveCoins' = liveCoins,
    edge' = edge,
    edgeLive' = edgeLive,
    opened' = opened,
    closedEdge' = closedEdge,
    closedOwnerSigned' = closedOwnerSigned,
    height' = height,
    lastInput' = RejectedReshapeInput({ reshape: r, signer: signer }),
    lastEvent' = NoEvent,
  }

  action openScopedEdge(s: Shape, c: Coin, pd: Key, auth: Authority, scope: Scope): bool = all {
    canOpenScoped(s, c, pd, auth, scope),
    coins' = coins,
    liveCoins' = liveCoins.exclude(Set(c)),
    edge' = {
      shape: s,
      coin: c,
      payoutDelegate: pd,
      makerAuth: auth,
      fundedDelegate: coins.get(c).delegate,
      scope: scope,
      value: coins.get(c).value,
    },
    edgeLive' = true,
    opened' = opened.union(Set(s)),
    closedEdge' = closedEdge,
    closedOwnerSigned' = closedOwnerSigned,
    height' = height,
    lastInput' = OpenInput({ shape: s, coin: c, payoutDelegate: pd, makerAuth: auth }),
    lastEvent' = EdgeOpenedEvent(s),
  }

  action reshape(r: Reshape, signer: Key): bool = reshapeScoped(r, signer, Plain)

  action openEdge(s: Shape, c: Coin, pd: Key, auth: Authority): bool =
    openScopedEdge(s, c, pd, auth, Plain)

  action rejectOpen(s: Shape, c: Coin, pd: Key, auth: Authority): bool = all {
    not(canOpen(s, c, pd, auth)),
    coins' = coins,
    liveCoins' = liveCoins,
    edge' = edge,
    edgeLive' = edgeLive,
    opened' = opened,
    closedEdge' = closedEdge,
    closedOwnerSigned' = closedOwnerSigned,
    height' = height,
    lastInput' = RejectedOpenInput({ shape: s, coin: c, payoutDelegate: pd, makerAuth: auth }),
    lastEvent' = NoEvent,
  }

  action closeEdge(p: Proof, auth: Authority, payOwner: Key, payDelegate: Key): bool = {
    val ownerSigned = (p == Mutual or p == Agreed) and auth == Owner
    all {
      canClose(p, auth, payOwner, payDelegate),
      coins' = coins.set(
        output(edge.shape),
        { owner: payOwner, delegate: payDelegate, scope: issuedScope(edge, ownerSigned), value: edge.value }
      ),
      liveCoins' = liveCoins.union(Set(output(edge.shape))),
      edge' = NoEdge,
      edgeLive' = false,
      opened' = opened,
      closedEdge' = closedEdge.set(edge.shape, edge),
      closedOwnerSigned' = closedOwnerSigned.set(edge.shape, ownerSigned),
      height' = height,
      lastInput' = CloseInput({ proof: p, makerAuth: auth, payOwner: payOwner, payDelegate: payDelegate }),
      lastEvent' = EdgeClosedEvent(edge.shape),
    }
  }

  action rejectClose(p: Proof, auth: Authority, payOwner: Key, payDelegate: Key): bool = all {
    edgeLive,
    not(canClose(p, auth, payOwner, payDelegate)),
    coins' = coins,
    liveCoins' = liveCoins,
    edge' = edge,
    edgeLive' = edgeLive,
    opened' = opened,
    closedEdge' = closedEdge,
    closedOwnerSigned' = closedOwnerSigned,
    height' = height,
    lastInput' = RejectedCloseInput({ proof: p, makerAuth: auth, payOwner: payOwner, payDelegate: payDelegate }),
    lastEvent' = NoEvent,
  }

  action tick = all {
    coins' = coins,
    liveCoins' = liveCoins,
    edge' = edge,
    edgeLive' = edgeLive,
    opened' = opened,
    closedEdge' = closedEdge,
    closedOwnerSigned' = closedOwnerSigned,
    height' = height + 1,
    lastInput' = TickInput,
    lastEvent' = NoEvent,
  }

  // Every accepting transition, over every parameter the model knows.
  // Parameters a rule refuses are drawn as freely as the ones it admits:
  // the preconditions, not the parameter sets, are what keep them out.
  action step = any {
    nondet r = AllReshapes.oneOf()
    nondet signer = Set(O, N).oneOf()
    nondet scope = Scopes.oneOf()
    reshapeScoped(r, signer, scope),
    nondet s = AllShapes.oneOf()
    nondet c = AllCoins.oneOf()
    nondet pd = PayoutDelegates.oneOf()
    nondet auth = AllAuthorities.oneOf()
    nondet scope = Scopes.oneOf()
    openScopedEdge(s, c, pd, auth, scope),
    nondet p = AllProofs.oneOf()
    nondet closeAuth = AllAuthorities.oneOf()
    nondet payOwner = Owners.oneOf()
    nondet payDelegate = PayoutDelegates.oneOf()
    closeEdge(p, closeAuth, payOwner, payDelegate),
    tick,
  }

  // ---------------------------------------------------------------------
  // Invariants
  // ---------------------------------------------------------------------

  def liveValue: int =
    liveCoins.fold(0, (sum, c) => sum + coins.get(c).value)
      + (if (edgeLive) edge.value else 0)

  // Reshapes and closes create no value and destroy none.
  val valueConserved = liveValue == Total

  // A node key never owns a coin: every coin is an owner's, delegated or
  // not.
  val nodeNeverOwns = liveCoins.forall(c => Owners.contains(coins.get(c).owner))

  // A reshape consumes its input: no coin and its reshape output are
  // ever live together.
  val reshapeConsumesItsInput =
    AllReshapes.forall(r =>
      not(liveCoins.contains(reshapeInput(r)) and liveCoins.contains(reshapeOutput(r)))
    )

  // F3: a live basic edge was opened by the maker's owner.
  val basicIsOwnerOpened = edgeLive and edge.shape == Basic implies edge.makerAuth == Owner

  // F2: a signer-opened edge was funded from a coin delegated to that
  // signer, and commits only the signer or nobody as payout delegate.
  val signerReachIsItsDelegation =
    edgeLive and edge.makerAuth == Signer implies
      (edge.fundedDelegate == N and (edge.payoutDelegate == NoKey or edge.payoutDelegate == N))

  val paidScopeFunded = implies(edgeLive and edge.scope != Plain and edge.makerAuth == Signer,
    edge.shape == Paid and edge.fundedDelegate == N and coins.get(edge.coin).scope == edge.scope)

  // C2 and C3′: every payout coin is the maker's owner's, carrying the
  // committed delegate unless the close was owner-signed.
  val payoutsAtCommittedDestinations =
    AllShapes.forall(s =>
      liveCoins.contains(output(s)) implies
        coins.get(output(s)).owner == O
          and coins.get(output(s)).delegate
            == issuedDelegate(closedEdge.get(s), closedOwnerSigned.get(s))
          and coins.get(output(s)).scope
            == issuedScope(closedEdge.get(s), closedOwnerSigned.get(s))
    )

  val heightAtLeastGenesis = height >= 1

  // ---------------------------------------------------------------------
  // Traces, exported as ITF fixtures and replayed against the kernel
  // ---------------------------------------------------------------------

  // The owner delegates to N, fires N by sweeping the coin back, and the
  // public bytes of both reshapes are resubmitted: neither lands, because
  // each one's input is gone. N cannot reshape the coin delegated to it
  // either.
  run reshapeReplayRejectedTest =
    init
      .then(reshape(DelegateToN, O))
      .then(rejectReshape(SweepN, N))
      .then(reshape(SweepN, O))
      .then(rejectReshape(DelegateToN, O))
      .then(rejectReshape(SweepN, O))
      .expect(liveCoins == Set(Swept)
        and coins.get(Swept).delegate == NoKey
        and not(canReshape(DelegateToN, O))
        and not(canReshape(SweepN, O)))

  // A delegate-signed basic open is refused, though the coin is its own
  // and the destination its own; the owner may open the same edge.
  run delegateSignedBasicOpenRejectedTest =
    init
      .then(reshape(DelegateToN, O))
      .then(rejectOpen(Basic, DelN, N, Signer))
      .then(openEdge(Basic, DelN, N, Owner))
      .expect(edgeLive and edge.makerAuth == Owner)

  // A delegate may name only itself or nobody as the payout delegate.
  run foreignDestinationRejectedTest =
    init
      .then(reshape(DelegateToN, O))
      .then(rejectOpen(Paid, DelN, N2, Signer))
      .then(openEdge(Paid, DelN, N, Signer))
      .expect(edgeLive and edge.payoutDelegate == N)

  // N cannot fund with a coin delegated to N2, nor with the owner's
  // undelegated coin.
  run otherDelegationRejectedTest =
    init
      .then(rejectOpen(Paid, GenO, NoKey, Signer))
      .then(reshape(DelegateToN2, O))
      .then(rejectOpen(Paid, DelN2, N, Signer))
      .expect(not(edgeLive) and liveCoins == Set(DelN2))

  // A close pays exactly the committed destination: not a third party,
  // and not the owner under another delegate. Paid, signer-opened.
  run closePaysOnlyCommittedTest =
    init
      .then(reshape(DelegateToN, O))
      .then(openEdge(Paid, DelN, N, Signer))
      .then(rejectClose(Agreed, Signer, T, N))
      .then(rejectClose(Agreed, Signer, O, NoKey))
      .then(rejectClose(Agreed, Signer, O, N2))
      .then(closeEdge(Agreed, Signer, O, N))
      .expect(liveCoins == Set(PaidOut) and coins.get(PaidOut).delegate == N)

  // An owner-signed close pays undelegated whatever the terms committed;
  // the committed delegate is refused for it. Basic, owner-opened with a
  // payout delegate the owner was free to commit.
  run ownerSignedClosePaysUndelegatedTest =
    init
      .then(reshape(DelegateToN, O))
      .then(openEdge(Basic, DelN, N2, Owner))
      .then(rejectClose(Mutual, Owner, O, N2))
      .then(closeEdge(Mutual, Owner, O, NoKey))
      .expect(coins.get(BasicOut).delegate == NoKey and closedOwnerSigned.get(Basic))

  // The same edge closed by the maker's signer pays the committed
  // delegate, and the timeout — which nobody signs — does too.
  run signerSignedClosePaysCommittedTest =
    init
      .then(openEdge(Basic, GenO, N, Owner))
      .then(rejectClose(Mutual, Signer, O, NoKey))
      .then(closeEdge(Mutual, Signer, O, N))
      .expect(coins.get(BasicOut).delegate == N and not(closedOwnerSigned.get(Basic)))

  run ownerSignedAgreementPaysUndelegatedTest =
    init
      .then(reshape(DelegateToN, O))
      .then(openEdge(Paid, DelN, N, Signer))
      .then(rejectClose(Agreed, Owner, O, N))
      .then(closeEdge(Agreed, Owner, O, NoKey))
      .expect(coins.get(PaidOut).delegate == NoKey and closedOwnerSigned.get(Paid))

  run timeoutPaysCommittedTest =
    init
      .then(openEdge(Basic, GenO, N2, Owner))
      .then(tick)
      .then(rejectClose(Timeout, Owner, O, NoKey))
      .then(closeEdge(Timeout, Owner, O, N2))
      .expect(coins.get(BasicOut).delegate == N2)
}
