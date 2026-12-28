INSERT INTO provider_resource (
    resource,
    policy,
    health
) VALUES (
    ?, ?, ?
)
ON CONFLICT (resource) DO UPDATE SET
    policy = excluded.policy,
    health = excluded.health;
