SELECT
    count(*) AS "tables!",
    count(CASE WHEN name = '_sqlx_migrations' THEN 1 END) AS "managed!"
FROM sqlite_schema
WHERE type = 'table';
