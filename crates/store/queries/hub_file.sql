INSERT INTO hub_files (object, size, repo, revision, path)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT DO NOTHING;
