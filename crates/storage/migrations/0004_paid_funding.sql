-- Each coin an owner signed to split off for a paid channel, so that a
-- buyer that stopped never asks for the same approval again.
CREATE TABLE paid_funding (
    chain BLOB NOT NULL CHECK (length(chain) = 32),
    coin BLOB NOT NULL CHECK (length(coin) = 32),
    owner BLOB NOT NULL CHECK (length(owner) = 33),
    -- The key that may spend the coin on a channel.
    signer BLOB NOT NULL CHECK (length(signer) = 33),
    -- The transport key of the provider it was split off for.
    provider BLOB NOT NULL CHECK (length(provider) = 32),
    -- The application's own approval of the amount.
    reservation BLOB CHECK (length(reservation) = 16),
    -- The signed transaction, and the newest block it was checked at: where it
    -- was planned, then where it landed or was given up.
    split BLOB NOT NULL,
    seen_height INTEGER NOT NULL,
    seen_payload BLOB NOT NULL CHECK (length(seen_payload) = 32),
    -- The opening in paid_setup that spends the coin.
    setup BLOB CHECK (length(setup) = 32),
    -- Whether none will: the coin could not come to be, or it is there to be
    -- split again for another amount.
    dropped INTEGER NOT NULL DEFAULT 0 CHECK (dropped IN (0, 1)),
    PRIMARY KEY (chain, coin),
    UNIQUE (chain, owner, signer, reservation),
    CHECK (dropped = 0 OR setup IS NULL)
) STRICT;

-- One split at a time waits for its provider's offer.
CREATE UNIQUE INDEX paid_funding_waiting
ON paid_funding (chain, owner, signer, provider)
WHERE setup IS NULL AND dropped = 0;
