SELECT coalesce(closed, expired) AS "height!: Vec<u8>"
FROM duty
WHERE
    provider = ? AND address = ?
    AND (closed IS NOT NULL OR expired IS NOT NULL)
ORDER BY 1 DESC
LIMIT 1;
