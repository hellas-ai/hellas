-- What this home asked for under grants it was given: one channel for each
-- grant, client and generation, and the jobs it proposed on that channel.
-- Unsigned 64-bit values are stored as the signed integer with the same bits.
CREATE TABLE grant_client_channel (
    channel BLOB PRIMARY KEY CHECK (length(channel) = 32),
    -- The latest provider time seen, in milliseconds.
    clock INTEGER NOT NULL,
    -- The highest nonce spent.
    nonce INTEGER NOT NULL,
    -- The proposal still waiting for the provider's answer.
    pending BLOB CHECK (length(pending) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE grant_client_job (
    channel BLOB NOT NULL REFERENCES grant_client_channel(channel),
    work BLOB NOT NULL CHECK (length(work) = 32),
    authorization BLOB NOT NULL,
    selection BLOB,
    client_signature BLOB NOT NULL CHECK (length(client_signature) = 64),
    provider_signature BLOB CHECK (length(provider_signature) = 64),
    result BLOB,
    PRIMARY KEY (channel, work),
    CHECK (result IS NULL OR provider_signature IS NOT NULL)
) STRICT, WITHOUT ROWID;
