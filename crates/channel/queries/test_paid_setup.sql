-- An opening nobody reads back, for a channel a test makes by itself.
INSERT INTO paid_setup (chain, side, setup, peer, offer, bundle, expired)
VALUES (?, ?, ?, zeroblob(32), x'', x'', 0)
ON CONFLICT DO NOTHING
