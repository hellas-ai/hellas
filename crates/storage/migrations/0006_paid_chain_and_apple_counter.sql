-- Recovery needs the trusted epochs and validator routes beyond the chain key.
CREATE TABLE paid_chain (
    chain BLOB PRIMARY KEY CHECK (length(chain) = 32),
    profile TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE apple_open_counter (
    credential BLOB PRIMARY KEY CHECK (length(credential) = 33),
    counter INTEGER NOT NULL CHECK (counter BETWEEN 1 AND 4294967295)
) STRICT, WITHOUT ROWID;
