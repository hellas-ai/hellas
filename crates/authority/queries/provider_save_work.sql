INSERT INTO provider_work (
    work_id,
    channel_id,
    nonce,
    authorization,
    client_signature,
    provider_signature,
    phase,
    admission,
    outcome,
    result
) VALUES (
    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
)
ON CONFLICT (work_id) DO UPDATE SET
    phase = excluded.phase,
    admission = excluded.admission,
    outcome = excluded.outcome,
    result = excluded.result
WHERE channel_id = excluded.channel_id
AND nonce = excluded.nonce
AND authorization = excluded.authorization
AND client_signature = excluded.client_signature
AND provider_signature = excluded.provider_signature
AND outcome IS NULL;
