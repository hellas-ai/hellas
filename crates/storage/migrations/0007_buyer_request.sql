DROP TABLE paid_purchase;

-- Keep the clock and spent nonces. Only unanswered and accepted jobs remain.
DROP TABLE grant_client_job;
ALTER TABLE grant_client_channel DROP COLUMN pending;
CREATE TABLE grant_client_job (
    channel BLOB NOT NULL REFERENCES grant_client_channel(channel),
    work BLOB NOT NULL CHECK (length(work) = 32),
    authorization BLOB NOT NULL,
    selection BLOB,
    client_signature BLOB NOT NULL CHECK (length(client_signature) = 64),
    provider_signature BLOB CHECK (length(provider_signature) = 64),
    PRIMARY KEY (channel, work)
) STRICT, WITHOUT ROWID;

-- The number and the buyer, provider and priced job are committed to by id.
-- A paid setup outlives the job and identifies the enrollment for replay.
CREATE TABLE buyer_request (
    id BLOB PRIMARY KEY,
    work BLOB NOT NULL,
    setup BLOB,
    outcome TEXT CHECK (outcome IN ('finished', 'unclear')),
    transcript BLOB
) STRICT;

CREATE INDEX buyer_request_work ON buyer_request (work);
CREATE INDEX paid_job_work ON paid_job (work) WHERE side = 'client';
CREATE INDEX grant_client_job_work ON grant_client_job (work);
