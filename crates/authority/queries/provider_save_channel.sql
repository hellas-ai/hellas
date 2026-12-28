INSERT INTO provider_channel (
    channel_id,
    grant_id,
    identity,
    nonce
) VALUES (
    ?, ?, ?, ?
)
ON CONFLICT (channel_id) DO UPDATE SET
    nonce = excluded.nonce
WHERE grant_id = excluded.grant_id
AND identity = excluded.identity
AND nonce <= excluded.nonce;
