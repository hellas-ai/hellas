INSERT INTO provider_admin (
    id,
    authority,
    enrollment,
    configuration,
    administration,
    work_administration,
    paid_policy
) VALUES (
    ?, ?, ?, ?, ?, ?, ?
)
ON CONFLICT (id) DO UPDATE SET
    authority = excluded.authority,
    enrollment = excluded.enrollment,
    configuration = excluded.configuration,
    administration = excluded.administration,
    work_administration = excluded.work_administration,
    paid_policy = excluded.paid_policy;
