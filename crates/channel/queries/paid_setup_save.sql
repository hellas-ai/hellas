INSERT INTO paid_setup (
    chain,
    side,
    setup,
    peer,
    offer,
    bundle,
    origin_height,
    origin_payload,
    expired
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (chain, side, setup) DO UPDATE SET
    bundle = excluded.bundle,
    origin_height = excluded.origin_height,
    origin_payload = excluded.origin_payload,
    expired = excluded.expired
