INSERT INTO buyer_request (id, work, setup) VALUES (?, ?, ?)
ON CONFLICT (id) DO UPDATE SET
    work = excluded.work,
    setup = excluded.setup,
    outcome = NULL,
    transcript = NULL
