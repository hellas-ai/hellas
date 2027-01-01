SELECT
    f.coin,
    f.split
FROM paid_funding AS f
LEFT JOIN paid_setup AS s
    ON f.chain = s.chain AND f.setup = s.setup AND s.side = 'client'
WHERE
    f.chain = ?
    AND f.owner = ?
    AND f.dropped = 0
    AND (f.setup IS NULL OR (s.origin_height IS NULL AND s.expired = 0))
