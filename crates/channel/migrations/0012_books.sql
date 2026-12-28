-- The root is the database's directory. The channel ID commits to the
-- network, funded edge and exact terms. Unsigned scalars are big endian.
CREATE TABLE paid_book (
    book BLOB NOT NULL PRIMARY KEY CHECK (length(book) = 32),
    network TEXT NOT NULL,
    setup_id BLOB NOT NULL,
    side INTEGER NOT NULL CHECK (side IN (0, 1)),
    generation BLOB NOT NULL CHECK (length(generation) = 8),
    origin_height BLOB NOT NULL CHECK (length(origin_height) = 8),
    height BLOB NOT NULL CHECK (length(height) = 8 AND height >= origin_height),
    payload BLOB NOT NULL CHECK (length(payload) = 32),
    contest BLOB,
    unpaid_through BLOB NOT NULL CHECK (length(unpaid_through) = 8),
    close_intent BLOB,
    agreed_consent BLOB,
    close_prepared BLOB,
    close_responded BLOB,
    consumed_height BLOB CHECK (length(consumed_height) = 8),
    consumed_payload BLOB CHECK (length(consumed_payload) = 32),
    live_height BLOB CHECK (length(live_height) = 8),
    live_a BLOB CHECK (length(live_a) = 8),
    live_b BLOB CHECK (length(live_b) = 8),
    settlement BLOB,
    works INTEGER NOT NULL,
    roots INTEGER NOT NULL,
    witnesses INTEGER NOT NULL,
    UNIQUE (book, side),
    FOREIGN KEY (network, setup_id, side, book)
    REFERENCES setup(network, setup_id, side, channel_id),
    CHECK ((consumed_height IS NULL) = (consumed_payload IS NULL)),
    CHECK ((consumed_height IS NULL) = (live_height IS NULL)),
    CHECK ((consumed_height IS NULL) = (live_a IS NULL)),
    CHECK ((consumed_height IS NULL) = (live_b IS NULL)),
    CHECK (origin_height <= live_height AND live_height < consumed_height),
    CHECK (settlement IS NULL OR consumed_height IS NOT NULL)
) STRICT;

-- Nonce floors and credit survive pruning, even with an empty work table.
CREATE TABLE paid_lane (
    book BLOB NOT NULL REFERENCES paid_book(book),
    payer INTEGER NOT NULL CHECK (payer IN (0, 1)),
    nonce_floor BLOB NOT NULL CHECK (length(nonce_floor) = 8),
    signed_amount BLOB NOT NULL CHECK (length(signed_amount) = 8),
    banked BLOB NOT NULL CHECK (length(banked) = 8 AND banked <= signed_amount),
    released BLOB NOT NULL CHECK (length(released) = 8),
    pruned BLOB NOT NULL CHECK (length(pruned) = 8 AND pruned <= released),
    violation BLOB,
    PRIMARY KEY (book, payer)
) STRICT;

-- One identity across active and terminal states. Only a signed receipt
-- has a cumulative value. Bodies belong to the content store, never here.
CREATE TABLE paid_work (
    book BLOB NOT NULL,
    side INTEGER NOT NULL,
    work BLOB NOT NULL CHECK (length(work) = 32),
    payer INTEGER NOT NULL CHECK (payer IN (0, 1)),
    nonce BLOB NOT NULL CHECK (length(nonce) = 8),
    authorization BLOB NOT NULL,
    selection BLOB,
    payer_signature BLOB NOT NULL,
    worker_signature BLOB,
    phase INTEGER NOT NULL CHECK (phase BETWEEN 0 AND 6),
    pending INTEGER NOT NULL CHECK (pending IN (0, 1)),
    result BLOB,
    result_signature BLOB,
    terminal BLOB,
    cumulative BLOB CHECK (length(cumulative) = 8),
    tree BLOB,
    witness BLOB,
    PRIMARY KEY (book, work),
    FOREIGN KEY (book, side) REFERENCES paid_book(book, side),
    FOREIGN KEY (book, payer) REFERENCES paid_lane(book, payer),
    UNIQUE (book, payer, nonce),
    UNIQUE (book, payer, cumulative),
    CHECK (pending = 0 OR (side = payer AND phase = 0 AND terminal IS NULL)),
    CHECK ((phase = 0) = (worker_signature IS NULL)),
    CHECK ((result IS NULL) = (result_signature IS NULL)),
    CHECK (terminal IS NULL OR result IS NULL),
    CHECK (cumulative IS NULL OR terminal IS NOT NULL)
) STRICT;

CREATE UNIQUE INDEX paid_exchange ON paid_work (book) WHERE pending = 1;
