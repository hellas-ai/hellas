INSERT INTO paid_job (
    chain,
    side,
    setup,
    work,
    phase,
    authorization,
    selection,
    client_signature,
    provider_signature,
    result,
    root,
    witness,
    outcome
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (chain, side, setup, work) DO UPDATE SET
    phase = excluded.phase,
    provider_signature = excluded.provider_signature,
    result = excluded.result,
    root = excluded.root,
    witness = excluded.witness,
    outcome = excluded.outcome
