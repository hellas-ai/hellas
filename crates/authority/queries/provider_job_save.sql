INSERT INTO provider_job (
    work, channel, authorization, client_signature, provider_signature, charge,
    selection, accepted, dispatched, outcome, result
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (work) DO UPDATE SET
    dispatched = excluded.dispatched,
    outcome = excluded.outcome,
    result = excluded.result;
