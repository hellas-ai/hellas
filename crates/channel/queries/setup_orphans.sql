-- A missing header must not turn an existing obligation into a fresh setup.
SELECT 1 AS "orphan!" FROM setup_revision WHERE network = ?1 AND setup_id = ?2
UNION ALL
SELECT 1 FROM paid_book WHERE network = ?1 AND setup_id = ?2
LIMIT 1;
