INSERT INTO paid_lane (
    book,
    payer,
    nonce_floor,
    signed_amount,
    banked,
    released,
    pruned,
    violation
) VALUES (
    ?, ?, ?, ?, ?, ?, ?, ?
)
ON CONFLICT (book, payer) DO UPDATE SET
    nonce_floor = excluded.nonce_floor,
    signed_amount = excluded.signed_amount,
    banked = excluded.banked,
    released = excluded.released,
    pruned = excluded.pruned,
    violation = excluded.violation
WHERE nonce_floor <= excluded.nonce_floor
AND signed_amount <= excluded.signed_amount;
