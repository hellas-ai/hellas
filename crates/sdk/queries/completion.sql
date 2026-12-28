SELECT
    output,
    transcript,
    provider_key,
    finished,
    reported,
    result IS NOT NULL AS "available!: bool"
FROM completion
WHERE owner = ? AND network = ? AND operation = ?;
