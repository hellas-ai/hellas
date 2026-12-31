SELECT MAX(origin_height) AS "height?: i64"
FROM paid_setup
WHERE chain = ? AND side = ?
