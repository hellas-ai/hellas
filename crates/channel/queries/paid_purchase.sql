SELECT
    work,
    request,
    state
FROM paid_purchase
WHERE chain = ? AND side = ? AND setup = ? AND nonce = ?
