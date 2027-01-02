INSERT INTO grant_client_channel (channel, clock, nonce)
VALUES (?, ?, ?)
ON CONFLICT (channel) DO UPDATE SET
    clock = excluded.clock,
    nonce = excluded.nonce;
