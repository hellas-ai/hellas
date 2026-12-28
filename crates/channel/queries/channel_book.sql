SELECT
    b.network,
    b.setup_id,
    b.side,
    b.generation,
    b.origin_height,
    b.height,
    b.payload,
    b.contest,
    b.unpaid_through,
    b.close_intent,
    b.agreed_consent,
    b.close_prepared,
    b.close_responded,
    b.consumed_height,
    b.consumed_payload,
    b.live_height,
    b.live_a,
    b.live_b,
    b.settlement,
    b.works,
    b.roots,
    b.witnesses,
    s.generation AS "setup_generation?"
FROM paid_book AS b
LEFT JOIN setup AS s
    ON
        b.network = s.network
        AND b.setup_id = s.setup_id
        AND b.side = s.side
        AND b.book = s.channel_id
WHERE b.book = ?;
