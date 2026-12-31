-- How each paid channel this home bought or sold was opened. The signed offer
-- holds every term; the bundle adds the signatures of the two sides.
CREATE TABLE paid_setup (
    -- The state key of the chain the channel is on.
    chain BLOB NOT NULL CHECK (length(chain) = 32),
    -- A home that buys from its own provider holds both sides.
    side TEXT NOT NULL CHECK (side IN ('client', 'provider')),
    setup BLOB NOT NULL CHECK (length(setup) = 32),
    -- The other side's transport key.
    peer BLOB NOT NULL CHECK (length(peer) = 32),
    offer BLOB NOT NULL,
    bundle BLOB NOT NULL,
    -- The block where this side first saw the channel live.
    origin_height INTEGER,
    origin_payload BLOB CHECK (length(origin_payload) = 32),
    -- Whether it ended without a channel.
    expired INTEGER NOT NULL CHECK (expired IN (0, 1)),
    PRIMARY KEY (chain, side, setup),
    CHECK ((origin_height IS NULL) = (origin_payload IS NULL)),
    CHECK (expired = 0 OR origin_height IS NULL)
) STRICT;

CREATE INDEX paid_setup_origin ON paid_setup (chain, side, origin_height);
