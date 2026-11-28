// Shared by coin-to-bond funding and bond-to-payment leasing.
module lease_scope {
  type Scope = Plain | Scoped({ maxPrice: int, expiry: int })

  pure def coversScope(funded: Scope, requested: Scope): bool =
    match requested {
      | Plain => true
      | Scoped(bounds) => match funded {
        | Plain => false
        | Scoped(limit) => bounds.maxPrice <= limit.maxPrice and bounds.expiry <= limit.expiry
      }
    }

  pure def permitsLease(scope: Scope, price: int, height: int, cutoff: int): bool =
    match scope {
      | Plain => false
      | Scoped(bounds) => price <= bounds.maxPrice and height < bounds.expiry and cutoff <= bounds.expiry
    }
}
