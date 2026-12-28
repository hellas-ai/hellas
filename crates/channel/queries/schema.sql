-- Ignore only the implicit primary key index of SQLx's own table.
-- No store here sets an application ID, so any other belongs to a stranger.
SELECT
    (
        SELECT max(application_id) FROM pragma_application_id
    ) AS "application!: i64",
    count(*) AS "objects!",
    count(
        CASE WHEN type = 'table' AND name = '_sqlx_migrations' THEN 1 END
    ) AS "managed!"
FROM sqlite_schema
WHERE NOT (type = 'index' AND tbl_name = '_sqlx_migrations' AND sql IS NULL);
