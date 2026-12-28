-- One client file per grant channel. The channel ID commits to network,
-- enrollment, grant, generation and client principal and key.
CREATE TABLE client_book (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    channel BLOB NOT NULL UNIQUE CHECK (length(channel) = 32),
    revision BLOB NOT NULL CHECK (length(revision) = 8),
    clock BLOB NOT NULL CHECK (length(clock) = 8),
    high_water BLOB NOT NULL CHECK (length(high_water) = 8),
    jobs INTEGER NOT NULL CHECK (jobs BETWEEN 0 AND 256)
) STRICT;

-- Only a newly migrated database may bind revision zero. A missing book
-- after pruning the final job must never silently reset the buyer's nonce.
INSERT INTO client_book (id, channel, revision, clock, high_water, jobs)
VALUES (1, zeroblob(32), zeroblob(8), zeroblob(8), zeroblob(8), 0);

CREATE TABLE client_work (
    channel BLOB NOT NULL REFERENCES client_book(channel),
    work BLOB PRIMARY KEY NOT NULL CHECK (length(work) = 32),
    nonce BLOB NOT NULL UNIQUE CHECK (length(nonce) = 8),
    authorization BLOB NOT NULL,
    selection BLOB,
    proposal BLOB NOT NULL,
    acceptance BLOB,
    result BLOB,
    pending INTEGER NOT NULL CHECK (pending IN (0, 1)),
    CHECK (result IS NULL OR acceptance IS NOT NULL),
    CHECK (pending = 0 OR acceptance IS NULL),
    CHECK (
        length(authorization) + length(proposal)
        + coalesce(length(selection), 0) <= 3584
    ),
    CHECK (
        coalesce(length(acceptance), 0) + coalesce(length(result), 0) <= 512
    )
) STRICT;

CREATE UNIQUE INDEX client_exchange ON client_work (channel) WHERE pending = 1;
