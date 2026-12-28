INSERT INTO provider_meta (
    id,
    format,
    network,
    authority_id,
    revision,
    clock,
    budgets,
    resources,
    allowances,
    histories,
    channels,
    works,
    holds
) VALUES (
    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
);
