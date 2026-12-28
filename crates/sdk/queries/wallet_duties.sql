-- With no address the key is a setup, or NULL to list every provider.
SELECT * FROM duty WHERE ?1 IS NOT NULL AND ?2 IS NULL AND setup = ?1
UNION ALL
SELECT * FROM duty
WHERE ?2 IS NOT NULL AND NOT ?3 AND provider = ?1 AND address = ?2
UNION ALL
SELECT * FROM duty
WHERE
    provider = ?1 AND address = ?2 AND ?3
    AND closed IS NULL AND expired IS NULL
UNION ALL
-- The empty BLOB starts the ordered range of all non-null BLOB providers.
SELECT * FROM duty WHERE ?1 IS NULL AND provider >= x''
ORDER BY provider, address, setup;
