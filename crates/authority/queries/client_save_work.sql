INSERT INTO client_work (
    channel, work, nonce, authorization, selection, proposal,
    acceptance, result, pending
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (work) DO UPDATE SET
    acceptance = excluded.acceptance,
    result = excluded.result,
    pending = excluded.pending
WHERE authorization = excluded.authorization
AND proposal = excluded.proposal
AND selection IS excluded.selection
AND (acceptance IS NULL OR acceptance = excluded.acceptance)
AND (result IS NULL OR result = excluded.result);
