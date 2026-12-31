SELECT clock, nonce, pending
FROM grant_client_channel
WHERE channel = ?;
