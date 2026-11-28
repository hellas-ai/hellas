# Registry correspondence

Quint models here abstract over coins and edges. The
[`work_payment.qnt`](work_payment.qnt) successor model also tracks logical
contests and exclusive leases. The deterministic schedules in
[`work_payment_traces.qnt`](work_payment_traces.qnt) replay those logical
transitions against Rust registry records.

## What exists in Rust and not here

| Rust | What it holds | Quint counterpart |
|---|---|---|
| `RegistryChunk` | one fixed 120-byte slice of a consensus record | none |
| `RegistryChunkId` | derived slot name, domain-separated from coin/edge ids | none |
| `RegistryDiff` / `RegistryMutation` | the bounded slot writes one operation makes | none |
| `ApplyOutcome::registry` | that diff, returned to the host for durable replay | none |
| `ApplyOutcome::public_event` being `Option` | an operation may commit state and announce nothing | registry-only work payment start and response, and `NoEvent` in the registry-free models |
| `View::registry_chunks` / `registry_value` | the live chunk set and its reassembly | none |
| `PendingPaymentClose` | one live contest per payment edge | logical contest in `work_payment.qnt` |
| `BondLease` | the exclusive one-slot lease of a payment channel over one tag-4 bond | logical lease in `work_payment.qnt` |

## Payment-close and lease correspondence

The Rust payment-close moves and proofs read and write a
`PendingPaymentClose` record. A bonded payment open creates a single-chunk
`BondLease`. Stake recovery and a successful Violation remove it. The prepaid
lifetime charge ends at the admission horizon. The remaining evidence window
through the filing cutoff is rent-free and counts toward the maximum edge
lifetime.
`work_payment.qnt` models committed timing, optional stake, direct
violation proofs, and stake recovery. Its deterministic replay fixtures
cover the concrete correspondence required by section 10.3 item 16.

`delegation.qnt` models the unleased tag-4 bond. Its traces cover delegated
funding, value conservation, immediate unsigned timeout and owner-signed
undelegated recovery. `lease_scope.qnt` supplies the scope checks shared by
that model and `work_payment.qnt`. The funding model checks that the bond
cannot widen the scope carried by the owner-delegated coin. The payment model
checks that each lease was created with owner authority or with a scope covering
the price, acquisition height and filing cutoff. Scope expiry leaves the lease
slot occupied. A successful stake recovery or violation clears it.

There are no other registry records. The challenge bitmap, the
live-game pointer and the winner record were deleted with the rest of
the unbuilt game surface: a record kind nothing writes is not coverage
owed, it is a promise. The game slice adds its records, its
transitions, and their model together.

## What that costs, precisely

These properties are **not** established by any abstract model today:

1. **No cross-chunk record invariant is proved abstractly.** That a
   value's chunks are all present, all in their own slots, and all agree
   on one length and record kind is enforced only by
   `View::registry_value` and tested only in `tests/view.rs`.
2. **No abstract atomicity claim covers a registry write.** The models
   capture atomicity by updating primed vars in one `action` block, and
   `src/store.rs` records that as a premise the implementation must
   honour. A registry write is outside that block, so
   "the chunk write and the edge effect commit together" is a Rust-side
   property, checked in `crates/chain/src/execution/kernel.rs` where
   both halves are replayed into one QMDB batch.
3. **The core payment model tracks logical changes.** The ITF schedule
   identifies the producing input. Replay checks that start and response
   write the contest slot without emitting a public event.
4. **A chunk swapped between two same-shaped values is undetectable.**
   A chunk body carries its namespace, record kind, index, count, and
   length, but not the logical key its slot id was derived from, so
   reassembly cannot tell one value's chunk from another's of identical
   shape in the same namespace. `tests/view.rs` pins this blind spot
   explicitly. Binding it is a record-body concern, not a substrate one.

## Payment and stake replay

`tests/support/itf_work_payment.rs` binds symbolic channels and contests to
their concrete IDs. After each step it compares the exact public event,
ordered registry mutations, decoded lease and contest fields, live edges and
coins, including payout owners, values, delegation scopes and fees. It checks the concrete rejection
reason and the full store snapshot after each refused transaction.
Authorization and result steps carry test
signatures into the concrete proof verifier. The traces include both
settlement orders, rejections for cross-job and cross-channel evidence,
equivocation between a finished result and a failure, a lease that stays
exclusive after payment closes, and recovery before any lease or at its
filing cutoff. Unbonded payment has a separate trace. The scoped-delegation
traces replay an owner reshape and node-signed opens, including absent or
expired scope, price and cutoff limits, a narrowed scope, and recovery at expiry.

The Rust tests in `tests/channel/work.rs` distinguish an empty lease or
contest slot from a malformed record. The replay compares the occupied
lease slot and its four fields. It checks that the slot is empty before
leasing and after stake disposition. The chain execution tests
also verify that registry and public object changes persist in one QMDB
batch.

The L1, fee and delegation ITF runners assert that every step leaves the
registry empty. The Stateright, sequence and state-machine tests make the
same assertion for the registry-free operations they exercise.

## What the directory holds now, and what it dropped

Three registry-free roots have Rust replay. `l1.qnt`,
`l1_fees.qnt` and `delegation.qnt` are typechecked, `quint test`ed, `quint run`
with named invariants, `quint verify`ed by Apalache, and — this is the
part that makes them evidence rather than decoration — exported as ITF
traces and replayed against the kernel by `tests/itf.rs`, which compares
coin owners and values, edge value, reserve, committed close fee,
timeout, parties and terms hash, the emitted event, and the rejection of
every input the model refused. `types.qnt`, `verifier.qnt`,
`accounting.qnt`, `terms.qnt`, `bounds.qnt` and `rules/invariants.qnt`
are the L1 models’ vocabulary and are reached through them.

`delegation.qnt` tracks coin owner, delegate and scope. It checks consuming
reshapes, signer admission, committed destinations and owner-signed recovery.
Its nine ITF traces replay the same decisions against `State::apply`, including
rejected transactions and the full live coin set. It covers Basic edges and
unleased work-stake bonds, including owner-signed timeout recovery. The counterparty
is a sole-key owner, so per-party recovery is exercised with its Owner close witness
while the maker acts as Signer. Payment contests and leased-bond recovery remain
covered by the concrete `tests/delegation.rs` transaction tests, not this model.

Three things were removed because they modelled a system that does not
exist, and the removal is recorded here rather than only in a commit
message:

- **`proof_lifetime.qnt`.** Its close vocabulary was
  `SelfContainedLatestProof`, `ViolationProof`, `BareSignedReceipt`,
  `StaleReceipt`. No kernel has ever had a self-contained latest-state
  proof; `Violation` was deleted with the seal apparatus; and a receipt
  is not a `Proof` variant at all, so "a stale receipt is not
  admissible" was a statement about a type the kernel cannot even
  decode. Its `liveWithinPaidLifetime` invariant forced a close at the
  horizon, which the kernel does not do — an edge stays live past its
  timeout until somebody submits a close.
- **`lifetime.qnt`.** It compared permanent, budgeted and bonded
  lifetime policies, a per-block rent bucket that a `tick` drained, a
  state bond, and a third-party collector paid out of the expired
  slot's value. The kernel charges one prepaid lifetime fee at open,
  priced from the committed timeout height, and has no rent, no state
  bond, and no collector.
- **`deps/assumptions.qnt`.** Not stale in content — every premise in it
  is real — but it was imported by no module, so it was never
  typechecked and never run, while `lib.rs` listed it in the
  correspondence table beside modules that are. Its premises now live
  with their consumers: `src/context.rs` (monotone height, network
  separation), `src/block.rs` (deterministic block order), `src/store.rs`
  (transaction atomicity, read isolation), `src/object.rs`
  (operator-trusted genesis), and the head of `verifier.qnt` (verifier
  soundness and determinism).

Nothing real was dropped with them. Value accounting, the close
reserve, the absence of a marginal close fee, close pricing at the
schedule committed at open, `Mutual` expiry, `Timeout` liveness, and the
timeout payout binding all live in `l1.qnt` / `l1_fees.qnt` over the same
buckets, and each one has been shown to fail under a kernel mutation
that should break it. The one assertion the deleted pair held that
`l1_fees.qnt` did not is now in `feeRaiseDoesNotStrandCloseTest`: after a
fee raise the current fee genuinely exceeds the whole reserve and the
close is still available.

Two value domains went with them and are worth naming, because their
absence is now a claim. `EconomicTerms` used to carry a
`stateBudgetRefund`, a `stateBondRefund` and a `slashExposure`; after
`lifetime.qnt` and the seal apparatus went, every caller passed zero for
all three. They are deleted rather than zeroed: a value domain nothing
can make nonzero is a domain a reader will believe the kernel has.

## When this file should be deleted

Update the correspondence inventory when the successor transitions gain
ITF traces carrying the registry record fields, with every field asserted
against the kernel in `tests/itf.rs`. A trace field
that is deserialized and never compared is worse than an unmodelled
one; it has already happened here once, on a bond-terms field the
replay read and never asserted.
