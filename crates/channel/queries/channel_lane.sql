SELECT
    payer,
    nonce_floor,
    signed_amount,
    banked,
    released,
    pruned,
    violation
FROM paid_lane
WHERE book = ?
ORDER BY payer;
