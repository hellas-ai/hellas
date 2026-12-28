SELECT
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
FROM paid_work
WHERE book = ?
ORDER BY payer, cumulative;
