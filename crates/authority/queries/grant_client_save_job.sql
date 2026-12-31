INSERT INTO grant_client_job (
    channel, work, authorization, selection, client_signature,
    provider_signature, result
) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (channel, work) DO UPDATE SET
    provider_signature = excluded.provider_signature,
    result = excluded.result;
