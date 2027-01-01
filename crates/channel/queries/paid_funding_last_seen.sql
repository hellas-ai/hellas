SELECT MAX(seen_height) AS "height?: i64"
FROM paid_funding
WHERE chain = ? AND owner = ?
