INSERT INTO paid_purchase (
    chain,
    side,
    setup,
    nonce,
    work,
    request,
    state
)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT DO UPDATE SET state = excluded.state
