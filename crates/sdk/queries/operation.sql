SELECT * FROM operation
WHERE
    ?2 IS NOT NULL AND ?3 IS NOT NULL
    AND owner = ?1 AND network = ?2 AND id = ?3
UNION ALL
-- The owner/network/id primary key tests id before fetching the row.
SELECT * FROM operation INDEXED BY sqlite_autoindex_operation_1
WHERE ?2 IS NULL AND owner = ?1 AND id = ?3
UNION ALL
SELECT * FROM operation INDEXED BY operation_job
WHERE ?3 IS NULL AND owner = ?1 AND network = ?2 AND job = ?4;
