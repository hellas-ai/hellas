-- Ignore only the implicit primary key index of SQLx's own table.
SELECT
    count(*) AS "objects!",
    count(
        CASE WHEN type = 'table' AND name = '_sqlx_migrations' THEN 1 END
    ) AS "managed!"
FROM sqlite_schema
WHERE NOT (type = 'index' AND tbl_name = '_sqlx_migrations' AND sql IS NULL);
