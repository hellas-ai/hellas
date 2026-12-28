-- One database per chain and local principal/delegate pair. Check the binding
-- before looking up even an empty wallet. Unsigned amounts and heights are BE.
CREATE TABLE wallet (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    chain_key TEXT NOT NULL,
    network TEXT NOT NULL,
    principal BLOB NOT NULL CHECK (length(principal) = 33),
    delegate BLOB NOT NULL CHECK (length(delegate) = 33)
) STRICT;

CREATE TABLE reservation (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    app BLOB UNIQUE CHECK (length(app) = 16),
    provider BLOB NOT NULL CHECK (length(provider) = 32),
    requested BLOB NOT NULL CHECK (length(requested) = 8),
    approved BLOB CHECK (approved = requested),
    coin BLOB NOT NULL CHECK (length(coin) = 32),
    inputs BLOB NOT NULL CHECK (
        length(inputs) IN (32, 64, 96, 128, 160, 192, 224, 256)
    ),
    delegation BLOB NOT NULL,
    change_value BLOB CHECK (length(change_value) = 8),
    floor_height BLOB NOT NULL CHECK (length(floor_height) = 8),
    floor_payload BLOB NOT NULL CHECK (length(floor_payload) = 32),
    signed BLOB,
    state TEXT NOT NULL CHECK (
        state IN ('Pending', 'Offered', 'Conflicted', 'Closed')
    ),
    CHECK (approved IS NOT NULL OR (signed IS NULL AND state = 'Pending')),
    CHECK (signed IS NOT NULL OR state = 'Pending')
) STRICT;

CREATE UNIQUE INDEX wallet_pending ON reservation (provider)
WHERE state = 'Pending';
CREATE UNIQUE INDEX wallet_signed_coin ON reservation (coin)
WHERE signed IS NOT NULL;

-- Selected inputs and delegated output remain reserved across providers.
-- Change may fund another split as soon as it is finalized.
CREATE TABLE coin_claim (
    coin BLOB PRIMARY KEY CHECK (length(coin) = 32),
    reservation_id BLOB NOT NULL REFERENCES reservation(id) ON DELETE CASCADE
) STRICT;
CREATE INDEX wallet_claims ON coin_claim (reservation_id);

-- Save the signed offer before touching the setup database. Keep the offer
-- until the setup takes ownership; channel and verified close are separate.
CREATE TABLE duty (
    setup BLOB PRIMARY KEY CHECK (length(setup) = 32),
    provider BLOB NOT NULL CHECK (length(provider) = 32),
    address TEXT NOT NULL,
    reservation_id BLOB UNIQUE REFERENCES reservation(id),
    pending BLOB,
    channel BLOB UNIQUE CHECK (length(channel) = 32),
    closed BLOB CHECK (length(closed) = 8),
    expired BLOB CHECK (length(expired) = 8),
    CHECK (channel IS NULL OR pending IS NULL),
    CHECK (expired IS NULL OR channel IS NULL),
    CHECK (closed IS NULL OR channel IS NOT NULL)
) STRICT;
CREATE INDEX wallet_duty ON duty (provider, address, setup);
CREATE INDEX wallet_active ON duty (provider, address, setup)
WHERE closed IS NULL AND expired IS NULL;
CREATE INDEX wallet_floor ON duty (provider, address, coalesce(closed, expired))
WHERE closed IS NOT NULL OR expired IS NOT NULL;
