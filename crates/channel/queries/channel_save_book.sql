INSERT INTO paid_book (
    book,
    network,
    setup_id,
    side,
    generation,
    origin_height,
    height,
    payload,
    contest,
    unpaid_through,
    close_intent,
    agreed_consent,
    close_prepared,
    close_responded,
    consumed_height,
    consumed_payload,
    live_height,
    live_a,
    live_b,
    settlement,
    works,
    roots,
    witnesses
)
SELECT candidate.*
FROM (VALUES (
    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
)) AS candidate
-- Creation can only insert. A stale update cannot recreate a vanished book.
WHERE ? OR EXISTS (SELECT 1 FROM paid_book WHERE book = ?)
ON CONFLICT (book) DO UPDATE SET
    generation = excluded.generation,
    height = excluded.height,
    payload = excluded.payload,
    contest = excluded.contest,
    unpaid_through = excluded.unpaid_through,
    close_intent = excluded.close_intent,
    agreed_consent = excluded.agreed_consent,
    close_prepared = excluded.close_prepared,
    close_responded = excluded.close_responded,
    consumed_height = excluded.consumed_height,
    consumed_payload = excluded.consumed_payload,
    live_height = excluded.live_height,
    live_a = excluded.live_a,
    live_b = excluded.live_b,
    settlement = excluded.settlement,
    works = excluded.works,
    roots = excluded.roots,
    witnesses = excluded.witnesses
WHERE generation = ?
AND origin_height = excluded.origin_height
AND side = excluded.side
AND network = excluded.network
AND setup_id = excluded.setup_id;
