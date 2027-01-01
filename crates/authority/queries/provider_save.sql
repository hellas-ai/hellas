INSERT INTO provider (
    id, network, authority, enrollment, configuration_revision, configuration,
    configuration_secrets, paid_policy
) VALUES (1, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (id) DO UPDATE SET
    authority = excluded.authority,
    enrollment = excluded.enrollment,
    configuration_revision = excluded.configuration_revision,
    configuration = excluded.configuration,
    configuration_secrets = excluded.configuration_secrets,
    paid_policy = excluded.paid_policy;
