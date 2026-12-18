INSERT INTO journal (id, key, kind, role)
VALUES (1, ?, ?, ?)
ON CONFLICT (id) DO NOTHING;
