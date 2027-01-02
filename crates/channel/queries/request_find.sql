SELECT
    r.work,
    r.setup,
    r.outcome AS "outcome: Outcome",
    CASE
        WHEN r.outcome = 'finished' THEN r.transcript
    END AS "transcript?: Vec<u8>"
FROM buyer_request r
LEFT JOIN paid_job p ON p.side = 'client' AND p.work = r.work
LEFT JOIN paid_channel pc
    ON (pc.chain, pc.side, pc.setup) = (p.chain, p.side, p.setup)
LEFT JOIN grant_client_job g ON g.work = r.work
WHERE r.id = ? AND (
    r.outcome IS NOT NULL
    OR (p.outcome IS NULL AND (p.phase != 0 OR pc.pending_proposal = p.work))
    OR g.work IS NOT NULL
)
