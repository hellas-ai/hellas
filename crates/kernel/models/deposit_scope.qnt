module deposit_scope {
  // Owners are named relative to the side whose terms carry the route.
  type Dest = EmptyDest | Own(bool) | Outside(int)
  type DepositScope = { maxDeposit: int, maxAward: int, remainder: Dest, maxJobPrice: int, expiry: int }
  type Scope = NoDeleg | Plain | Scoped(DepositScope)

  pure def coversScope(funded: Scope, requested: Scope): bool = match requested {
    | Scoped(r) => match funded {
      | Scoped(f) => r.maxDeposit <= f.maxDeposit and r.maxAward <= f.maxAward and r.remainder == f.remainder
        and r.maxJobPrice <= f.maxJobPrice and r.expiry <= f.expiry
      | _ => false
    }
    | _ => true
  }
}
