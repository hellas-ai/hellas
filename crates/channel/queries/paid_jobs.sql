SELECT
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
FROM paid_job
WHERE chain = ? AND side = ? AND setup = ?
