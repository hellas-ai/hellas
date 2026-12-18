CREATE TABLE head (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    identity BLOB NOT NULL CHECK (length(identity) = 16),
    generation BLOB NOT NULL CHECK (length(generation) = 8)
) STRICT;

-- Generation is an unsigned big-endian u64, including values above i64::MAX.
INSERT INTO head (id, identity, generation)
VALUES (1, randomblob(16), zeroblob(8));

CREATE TABLE work_owned (
    id INTEGER PRIMARY KEY CHECK (id = 1)
) STRICT;

CREATE TABLE pins (
    name TEXT PRIMARY KEY CHECK (length(cast(name AS BLOB)) BETWEEN 1 AND 4096),
    value BLOB NOT NULL CHECK (length(value) > 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE declarations (
    name TEXT PRIMARY KEY REFERENCES pins(name) ON DELETE CASCADE,
    digest BLOB NOT NULL CHECK (length(digest) = 32)
) STRICT, WITHOUT ROWID;

CREATE TABLE hub_files (
    object BLOB NOT NULL CHECK (length(object) = 32),
    size INTEGER NOT NULL CHECK (size >= 0),
    repo TEXT NOT NULL,
    revision TEXT NOT NULL,
    path TEXT NOT NULL,
    PRIMARY KEY (object, size, repo, revision, path)
) STRICT, WITHOUT ROWID;
