INSERT INTO provider_grant (id, definition, generation) VALUES (?, ?, ?)
ON CONFLICT (id) DO UPDATE SET
    definition = excluded.definition,
    generation = excluded.generation;
