SELECT
    provider.network,
    provider.authority,
    provider.enrollment,
    provider.configuration_revision,
    provider.configuration,
    provider.configuration_secrets,
    provider.paid_policy,
    provider_clock.at
FROM provider
INNER JOIN provider_clock ON provider.id = provider_clock.id;
