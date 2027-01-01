-- The provider this home runs: who may administer it and what its owner has
-- configured.
CREATE TABLE provider (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    network TEXT NOT NULL,
    -- The owner, and every authority grant and credential issued under it.
    authority BLOB NOT NULL,
    -- The keys it signs and accepts connections with.
    enrollment BLOB,
    -- The daemon's configuration, and the secrets that were written in it.
    configuration_revision INTEGER,
    configuration TEXT,
    configuration_secrets BLOB,
    -- The terms of its paid offers.
    paid_policy BLOB,
    CHECK ((configuration_revision IS NULL) = (configuration IS NULL)),
    CHECK ((configuration IS NULL) = (configuration_secrets IS NULL))
) STRICT;

-- The latest time anything was decided at, in milliseconds. It never goes back.
CREATE TABLE provider_clock (
    id INTEGER PRIMARY KEY REFERENCES provider,
    at INTEGER NOT NULL
) STRICT;

-- What the provider can run or fetch, on which terms.
CREATE TABLE provider_resource (
    resource BLOB PRIMARY KEY CHECK (length(resource) = 32),
    policy BLOB NOT NULL,
    -- Whether the current configuration still offers it.
    configured INTEGER NOT NULL CHECK (configured IN (0, 1)),
    -- Counts the jobs that ended on it, so that a repair names what it saw.
    revision INTEGER NOT NULL,
    -- Whether a job used more than it was allowed. The owner clears this.
    quarantined INTEGER NOT NULL CHECK (quarantined IN (0, 1))
) STRICT, WITHOUT ROWID;

-- The limits of each account, pool and subject, and what was used of them.
CREATE TABLE provider_budget (
    node BLOB PRIMARY KEY,
    budget BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE provider_grant (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    definition BLOB NOT NULL,
    -- Its clients' channels start over when the owner raises this.
    generation INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- The earlier definitions that a job in provider_job was accepted under.
CREATE TABLE provider_grant_history (
    id BLOB NOT NULL REFERENCES provider_grant,
    revision INTEGER NOT NULL,
    definition BLOB NOT NULL,
    PRIMARY KEY (id, revision)
) STRICT, WITHOUT ROWID;

CREATE TABLE provider_channel (
    channel BLOB PRIMARY KEY CHECK (length(channel) = 32),
    grant_id BLOB NOT NULL REFERENCES provider_grant,
    generation INTEGER NOT NULL,
    client BLOB NOT NULL,
    -- The highest nonce the client has proposed a job with.
    nonce INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- The jobs of a channel. One that ended keeps its row until its result can no
-- longer be fetched.
CREATE TABLE provider_job (
    work BLOB PRIMARY KEY CHECK (length(work) = 32),
    channel BLOB NOT NULL REFERENCES provider_channel,
    authorization BLOB NOT NULL,
    client_signature BLOB NOT NULL CHECK (length(client_signature) = 64),
    provider_signature BLOB NOT NULL CHECK (length(provider_signature) = 64),
    -- What it holds of each budget above its grant until it ends.
    charge BLOB NOT NULL,
    -- The Fetch route the provider admitted.
    selection BLOB,
    -- Who asked for it and under which authority grants, when it was accepted
    -- and when it was started.
    accepted BLOB NOT NULL,
    dispatched BLOB,
    outcome TEXT CHECK (
        outcome IN ('finished', 'failed', 'released', 'indeterminate')
    ),
    result BLOB,
    CHECK (result IS NULL OR outcome IN ('finished', 'failed')),
    CHECK (outcome IS NULL OR (outcome = 'released') = (dispatched IS NULL))
) STRICT, WITHOUT ROWID;

CREATE INDEX provider_job_channel ON provider_job (channel);
