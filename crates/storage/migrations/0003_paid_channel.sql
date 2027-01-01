-- What one side of a paid channel knows: the last block it read the channel
-- at, what each side has signed for as the payer, and how the channel closes.
CREATE TABLE paid_channel (
    chain BLOB NOT NULL,
    side TEXT NOT NULL,
    setup BLOB NOT NULL,
    cursor_height INTEGER NOT NULL,
    cursor_payload BLOB NOT NULL CHECK (length(cursor_payload) = 32),
    -- The most this payer has signed for in all, and how much of it a close
    -- would pay now.
    client_signed INTEGER NOT NULL,
    client_banked INTEGER NOT NULL,
    -- The price of released results this payer did not pay for.
    client_unpaid INTEGER NOT NULL,
    -- The highest nonce this payer has proposed a job with.
    client_nonce INTEGER NOT NULL,
    provider_signed INTEGER NOT NULL,
    provider_banked INTEGER NOT NULL,
    provider_unpaid INTEGER NOT NULL,
    provider_nonce INTEGER NOT NULL,
    -- The job whose proposal may still be answered.
    pending_proposal BLOB CHECK (length(pending_proposal) = 32),
    -- The contest on the chain at the cursor.
    contest BLOB,
    -- What this side has signed to close the channel.
    close_intent BLOB,
    agreed_consent BLOB,
    close_prepared BLOB,
    close_responded BLOB,
    -- The first read that found the channel closed, and what that close paid.
    edge_consumed BLOB,
    settlement BLOB,
    -- Proof that this side broke the terms as the worker.
    client_violation BLOB,
    provider_violation BLOB,
    PRIMARY KEY (chain, side, setup),
    FOREIGN KEY (chain, side, setup) REFERENCES paid_setup
) STRICT;

-- The jobs of a channel. One that ended keeps its row until nobody can claim
-- its payment or use its result as evidence.
CREATE TABLE paid_job (
    chain BLOB NOT NULL,
    side TEXT NOT NULL,
    setup BLOB NOT NULL,
    work BLOB NOT NULL CHECK (length(work) = 32),
    -- 0 half-signed, 1 accepted, 2 running, 3 ready, 4 verified, 5 delivered,
    -- 6 streaming. For a job that ended, the phase it ended in.
    phase INTEGER NOT NULL CHECK (phase BETWEEN 0 AND 6),
    authorization BLOB NOT NULL,
    -- The Fetch route the provider admitted.
    selection BLOB,
    client_signature BLOB NOT NULL CHECK (length(client_signature) = 64),
    provider_signature BLOB CHECK (length(provider_signature) = 64),
    -- The provider's signed result, until the job ends.
    result BLOB,
    -- The tree that keeps the job's input and output in the content store.
    root BLOB,
    -- A signed result that can still prove the worker broke the terms.
    witness BLOB,
    -- How the job ended.
    outcome BLOB,
    PRIMARY KEY (chain, side, setup, work),
    FOREIGN KEY (chain, side, setup) REFERENCES paid_channel,
    CHECK ((phase = 0) = (provider_signature IS NULL)),
    CHECK (outcome IS NULL OR result IS NULL)
) STRICT;

-- Each job this side proposed to buy, and what became of it. The job's own row
-- goes in time.
CREATE TABLE paid_purchase (
    chain BLOB NOT NULL,
    side TEXT NOT NULL,
    setup BLOB NOT NULL,
    nonce INTEGER NOT NULL,
    work BLOB NOT NULL CHECK (length(work) = 32),
    -- The commitment to the request the job was proposed for.
    request BLOB NOT NULL CHECK (length(request) = 32),
    state TEXT NOT NULL CHECK (
        state IN ('proposed', 'accepted', 'not accepted', 'unpaid', 'paid')
    ),
    PRIMARY KEY (chain, side, setup, nonce),
    FOREIGN KEY (chain, side, setup) REFERENCES paid_channel
) STRICT;
