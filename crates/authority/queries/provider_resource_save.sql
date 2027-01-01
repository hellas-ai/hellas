INSERT INTO provider_resource (
    resource, policy, configured, revision, quarantined
) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (resource) DO UPDATE SET
    policy = excluded.policy,
    configured = excluded.configured,
    revision = excluded.revision,
    quarantined = excluded.quarantined;
