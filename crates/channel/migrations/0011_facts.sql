-- Each paid database belongs to one local root. A setup is identified by
-- network and edge. Its endpoint side never changes.
CREATE TABLE setup (
    network TEXT NOT NULL,
    setup_id BLOB NOT NULL CHECK (length(setup_id) = 32),
    side INTEGER NOT NULL CHECK (side IN (0, 1)),
    generation BLOB NOT NULL CHECK (length(generation) = 8),
    revision INTEGER CHECK (revision BETWEEN 1 AND 3),
    peer BLOB CHECK (length(peer) = 32),
    offer BLOB CHECK (length(offer) <= 4194304),
    channel_id BLOB UNIQUE CHECK (length(channel_id) = 32),
    descriptor BLOB CHECK (length(descriptor) <= 4194304),
    open_pending INTEGER NOT NULL DEFAULT 0 CHECK (open_pending IN (0, 1)),
    observed_height BLOB CHECK (length(observed_height) = 8),
    finalized INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
    origin_height BLOB CHECK (length(origin_height) = 8),
    origin_payload BLOB CHECK (length(origin_payload) = 32),
    end_code INTEGER CHECK (end_code BETWEEN 0 AND 3),
    PRIMARY KEY (network, setup_id),
    UNIQUE (network, setup_id, side, channel_id),
    FOREIGN KEY (network, setup_id, revision)
    REFERENCES setup_revision(network, setup_id, revision),
    CHECK ((peer IS NULL) = (offer IS NULL)),
    CHECK (offer IS NULL OR revision IS NOT NULL),
    CHECK (revision IS NULL OR (descriptor IS NULL) = (channel_id IS NULL)),
    CHECK ((descriptor IS NOT NULL) = (coalesce(revision, 0) >= 2 + side)),
    CHECK (
        open_pending = 0 OR (side = 1 AND revision = 3 AND end_code IS NULL)
    ),
    CHECK (finalized = 0 OR observed_height IS NOT NULL),
    CHECK ((origin_height IS NULL) = (origin_payload IS NULL)),
    CHECK ((origin_height IS NOT NULL) = (end_code IS 0)),
    CHECK (
        origin_height IS NULL
        OR (origin_height = observed_height AND finalized = 1)
    )
) STRICT;

-- Keep each signed revision and the link to its immutable predecessor.
CREATE TABLE setup_revision (
    network TEXT NOT NULL,
    setup_id BLOB NOT NULL,
    revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 3),
    predecessor INTEGER CHECK (predecessor < revision),
    bundle BLOB NOT NULL CHECK (length(bundle) BETWEEN 1 AND 4194304),
    PRIMARY KEY (network, setup_id, revision),
    FOREIGN KEY (network, setup_id) REFERENCES setup(network, setup_id),
    FOREIGN KEY (network, setup_id, predecessor)
    REFERENCES setup_revision(network, setup_id, revision)
) STRICT;
