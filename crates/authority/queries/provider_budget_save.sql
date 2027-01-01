INSERT INTO provider_budget (node, budget) VALUES (?, ?)
ON CONFLICT (node) DO UPDATE SET budget = excluded.budget;
