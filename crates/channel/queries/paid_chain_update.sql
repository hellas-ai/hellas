INSERT INTO paid_chain (chain, profile) VALUES (?, ?)
ON CONFLICT (chain) DO UPDATE SET profile = excluded.profile
