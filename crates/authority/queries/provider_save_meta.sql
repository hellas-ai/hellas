UPDATE provider_meta
SET
    revision = ?,
    clock = ?,
    budgets = ?,
    resources = ?,
    allowances = ?,
    histories = ?,
    channels = ?,
    works = ?,
    holds = ?
WHERE revision = ? AND clock <= ?;
