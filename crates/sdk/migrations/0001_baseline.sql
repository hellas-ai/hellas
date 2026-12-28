-- One row per deliberate purchase or grant attempt. Unsigned 64-bit values are
-- eight big-endian bytes, because SQLite integers are signed.
CREATE TABLE operation (
    id BLOB NOT NULL CHECK (length(id) = 16),
    -- Writes name the revision they read, so a stale handle changes nothing.
    revision INTEGER NOT NULL CHECK (revision >= 0),
    owner BLOB NOT NULL CHECK (length(owner) = 33),
    network TEXT NOT NULL,
    provider TEXT NOT NULL,
    -- What a caller without an ID continues. Buying again moves it on.
    selector TEXT,
    input BLOB NOT NULL CHECK (length(input) = 32),
    retain INTEGER NOT NULL CHECK (retain IN (0, 1)),
    -- Paid work.
    job BLOB CHECK (length(job) = 32),
    price BLOB CHECK (length(price) = 8),
    seed BLOB CHECK (length(seed) = 32),
    -- Grant work.
    resource BLOB CHECK (length(resource) = 32),
    grant_id BLOB CHECK (length(grant_id) = 16),
    holder BLOB CHECK (length(holder) = 33),
    generation BLOB CHECK (length(generation) = 8),
    -- Set before funding. A bound operation never funds another channel.
    bound INTEGER NOT NULL CHECK (bound IN (0, 1)),
    -- Internal wallet reservation. Attaching to a retained channel needs none.
    funding BLOB CHECK (length(funding) = 16),
    channel BLOB CHECK (length(channel) = 32),
    -- The paid proposal, recorded before it can leave this process.
    setup BLOB CHECK (length(setup) = 32),
    nonce BLOB CHECK (length(nonce) = 8),
    request BLOB CHECK (length(request) = 32),
    -- The paid acceptance or the grant proposal.
    authorization BLOB,
    work BLOB CHECK (length(work) = 32),
    -- 0 never accepted, 1 unpaid, 2 paid.
    disposition INTEGER CHECK (disposition IN (0, 1, 2)),
    -- Cleared only when the buyer knows the certificate was acknowledged.
    payment_pending INTEGER NOT NULL CHECK (payment_pending IN (0, 1)),
    PRIMARY KEY (owner, network, id),
    UNIQUE (owner, network, provider, selector),
    CHECK (funding IS NULL OR (bound = 1 AND job IS NOT NULL)),
    CHECK (payment_pending = 0 OR (job IS NOT NULL AND work IS NOT NULL)),
    CHECK ((resource IS NULL) = (grant_id IS NULL)),
    CHECK ((resource IS NULL) = (holder IS NULL)),
    CHECK (generation IS NULL OR resource IS NOT NULL),
    CHECK ((job IS NULL) = (resource IS NOT NULL)),
    CHECK ((job IS NULL) = (price IS NULL)),
    CHECK ((job IS NULL) = (seed IS NULL)),
    CHECK ((setup IS NULL) = (nonce IS NULL)),
    CHECK ((setup IS NULL) = (request IS NULL)),
    CHECK (setup IS NULL OR (bound = 1 AND channel IS NOT NULL)),
    CHECK (work IS NOT NULL OR (authorization IS NULL AND disposition IS NULL))
) STRICT;

CREATE INDEX operation_job ON operation (owner, network, job);

-- Only one operation may be selected for a paid job at a given provider.
CREATE UNIQUE INDEX selected_purchase ON operation (
    owner, network, provider, job
)
WHERE selector IS NOT NULL;

-- A verified result and any bytes its caller allowed us to retain.
CREATE TABLE completion (
    owner BLOB NOT NULL,
    network TEXT NOT NULL,
    operation BLOB NOT NULL,
    output BLOB NOT NULL CHECK (length(output) = 32),
    transcript BLOB NOT NULL,
    provider_key TEXT NOT NULL,
    finished INTEGER NOT NULL CHECK (finished IN (0, 1)),
    reported INTEGER NOT NULL CHECK (reported IN (0, 1)),
    result BLOB,
    PRIMARY KEY (owner, network, operation),
    FOREIGN KEY (owner, network, operation)
    REFERENCES operation(owner, network, id)
) STRICT, WITHOUT ROWID;
