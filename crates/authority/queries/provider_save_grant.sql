INSERT INTO provider_grant (
    grant_id,
    generation,
    definition
) VALUES (
    ?, ?, ?
)
ON CONFLICT (grant_id) DO UPDATE SET
    generation = excluded.generation,
    definition = excluded.definition
WHERE generation <= excluded.generation;
