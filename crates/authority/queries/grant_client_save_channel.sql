INSERT INTO grant_client_channel (channel, clock, nonce, pending)
VALUES (?, ?, ?, ?)
ON CONFLICT (channel) DO UPDATE SET
    clock = excluded.clock,
    nonce = excluded.nonce,
    pending = excluded.pending;
