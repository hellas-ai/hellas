SELECT
    coin,
    reservation,
    split,
    seen_height,
    seen_payload
FROM paid_funding
WHERE
    chain = ?
    AND owner = ?
    AND signer = ?
    AND provider = ?
    AND setup IS NULL
    AND dropped = 0
