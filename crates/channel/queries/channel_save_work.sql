INSERT INTO paid_work (
    book,
    side,
    work,
    payer,
    nonce,
    authorization,
    selection,
    payer_signature,
    worker_signature,
    phase,
    pending,
    result,
    result_signature,
    terminal,
    cumulative,
    tree,
    witness
) VALUES (
    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
)
ON CONFLICT (book, work) DO UPDATE SET
    worker_signature = excluded.worker_signature,
    phase = excluded.phase,
    pending = excluded.pending,
    result = excluded.result,
    result_signature = excluded.result_signature,
    terminal = excluded.terminal,
    cumulative = excluded.cumulative,
    tree = excluded.tree,
    witness = excluded.witness
WHERE authorization = excluded.authorization
AND payer_signature = excluded.payer_signature
AND selection IS excluded.selection
AND (worker_signature IS NULL OR worker_signature = excluded.worker_signature);
