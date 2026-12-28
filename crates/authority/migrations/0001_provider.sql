-- One authority owns a private database. Unsigned scalars are big endian.
-- Counts bind retained sets to their owner, including empty nonce lanes.
CREATE TABLE provider_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    format INTEGER NOT NULL,
    network TEXT NOT NULL,
    authority_id BLOB NOT NULL CHECK (length(authority_id) = 32),
    revision BLOB NOT NULL CHECK (length(revision) = 8),
    clock BLOB NOT NULL CHECK (length(clock) = 8),
    budgets INTEGER NOT NULL CHECK (budgets BETWEEN 0 AND 1024),
    resources INTEGER NOT NULL CHECK (resources BETWEEN 0 AND 256),
    allowances INTEGER NOT NULL CHECK (allowances BETWEEN 0 AND 256),
    histories INTEGER NOT NULL CHECK (histories >= 0),
    channels INTEGER NOT NULL CHECK (channels BETWEEN 0 AND 256),
    works INTEGER NOT NULL CHECK (works >= 0),
    holds INTEGER NOT NULL CHECK (holds BETWEEN 0 AND 256)
) STRICT;

-- Auth owns the credential and delegation tree, including recovery generation.
-- These facts change on administration, independently of work and clock ticks.
CREATE TABLE provider_admin (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    authority BLOB NOT NULL CHECK (length(authority) BETWEEN 1 AND 4194304),
    enrollment BLOB CHECK (length(enrollment) BETWEEN 1 AND 4194304),
    configuration BLOB CHECK (length(configuration) BETWEEN 1 AND 4194304),
    administration BLOB CHECK (length(administration) BETWEEN 1 AND 4194304),
    work_administration BLOB
    CHECK (length(work_administration) BETWEEN 1 AND 4194304),
    paid_policy BLOB CHECK (length(paid_policy) BETWEEN 1 AND 4194304)
) STRICT;

-- Seven meters by four calendar windows. Window ids follow the owner's
-- monotone clock. A rollover or a full unsigned counter cannot grow a row.
CREATE TABLE provider_budget (
    node BLOB PRIMARY KEY NOT NULL,
    spec BLOB NOT NULL CHECK (length(spec) BETWEEN 1 AND 4194304),
    usage BLOB NOT NULL CHECK (length(usage) = 224)
) STRICT;

CREATE TABLE provider_resource (
    resource BLOB PRIMARY KEY NOT NULL CHECK (length(resource) = 32),
    policy BLOB NOT NULL CHECK (length(policy) BETWEEN 1 AND 4194304),
    health BLOB NOT NULL CHECK (length(health) BETWEEN 1 AND 4194304)
) STRICT;

CREATE TABLE provider_grant (
    grant_id BLOB PRIMARY KEY NOT NULL CHECK (length(grant_id) = 16),
    generation BLOB NOT NULL CHECK (length(generation) = 8),
    definition BLOB NOT NULL CHECK (length(definition) BETWEEN 1 AND 4194304)
) STRICT;

CREATE TABLE provider_history (
    grant_id BLOB NOT NULL REFERENCES provider_grant(grant_id),
    revision BLOB NOT NULL CHECK (length(revision) = 8),
    definition BLOB NOT NULL CHECK (length(definition) BETWEEN 1 AND 4194304),
    PRIMARY KEY (grant_id, revision)
) STRICT;

CREATE TABLE provider_channel (
    channel_id BLOB PRIMARY KEY NOT NULL CHECK (length(channel_id) = 32),
    grant_id BLOB NOT NULL REFERENCES provider_grant(grant_id),
    identity BLOB NOT NULL CHECK (length(identity) BETWEEN 1 AND 4194304),
    nonce BLOB NOT NULL CHECK (length(nonce) = 8)
) STRICT;

-- Retain the original signed acceptance after settlement. The recorded phase
-- distinguishes a release before dispatch from an interrupted running job.
CREATE TABLE provider_work (
    work_id BLOB PRIMARY KEY NOT NULL CHECK (length(work_id) = 32),
    channel_id BLOB NOT NULL REFERENCES provider_channel(channel_id),
    nonce BLOB NOT NULL CHECK (length(nonce) = 8),
    authorization BLOB NOT NULL
    CHECK (length(authorization) BETWEEN 1 AND 4194304),
    client_signature BLOB NOT NULL,
    provider_signature BLOB NOT NULL,
    phase INTEGER NOT NULL CHECK (phase IN (1, 2, 6)),
    admission BLOB NOT NULL CHECK (length(admission) BETWEEN 1 AND 4194304),
    outcome BLOB,
    result BLOB CHECK (length(result) BETWEEN 1 AND 4194304),
    CHECK (result IS NULL OR outcome IS NOT NULL),
    UNIQUE (channel_id, nonce)
) STRICT;

-- Each reservation records its complete ordered path and original debit.
-- No current budget limit participates in restoring a hold.
CREATE TABLE provider_hold (
    work_id BLOB PRIMARY KEY NOT NULL REFERENCES provider_work(work_id),
    reservation BLOB NOT NULL CHECK (length(reservation) BETWEEN 1 AND 4194304)
) STRICT;
