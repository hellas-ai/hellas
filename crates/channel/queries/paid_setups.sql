SELECT
    peer,
    offer,
    bundle,
    origin_height,
    origin_payload,
    expired AS "expired: bool"
FROM paid_setup
WHERE chain = ? AND side = ?
ORDER BY setup
