INSERT INTO provider_budget (
    node,
    spec,
    usage
) VALUES (
    ?, ?, ?
)
ON CONFLICT (node) DO UPDATE SET
    spec = excluded.spec,
    usage = excluded.usage;
