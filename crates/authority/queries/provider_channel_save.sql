INSERT INTO provider_channel (channel, grant_id, generation, client, nonce)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (channel) DO UPDATE SET nonce = excluded.nonce;
