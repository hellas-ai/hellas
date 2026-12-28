INSERT INTO operation (
    id,
    revision,
    owner,
    network,
    provider,
    selector,
    input,
    retain,
    job,
    price,
    seed,
    resource,
    grant_id,
    holder,
    generation,
    bound,
    funding,
    channel,
    setup,
    nonce,
    request,
    authorization,
    work,
    disposition,
    payment_pending
)
VALUES (
    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
)
ON CONFLICT DO NOTHING;
