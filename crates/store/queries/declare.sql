INSERT INTO declarations (name, digest) VALUES (?, ?)
ON CONFLICT (name) DO UPDATE SET digest = excluded.digest;
