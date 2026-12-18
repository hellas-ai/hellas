CREATE TABLE journal (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    key BLOB NOT NULL CHECK (length(key) = 32),
    kind INTEGER NOT NULL CHECK (kind > 0),
    role INTEGER NOT NULL CHECK (role IN (0, 1)),
    generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    checkpoint BLOB CHECK (length(checkpoint) <= 4194304),
    CHECK ((generation = 0) = (checkpoint IS NULL))
) STRICT;

CREATE TABLE record (
    seq INTEGER PRIMARY KEY,
    journal_id INTEGER NOT NULL DEFAULT 1 REFERENCES journal(id),
    payload BLOB NOT NULL CHECK (length(payload) <= 4194304)
) STRICT;
