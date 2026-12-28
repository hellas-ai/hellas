SELECT * FROM reservation WHERE ?1 IS NOT NULL AND id = ?1
UNION ALL
-- Separate seeks avoid an OR scan on small wallets. Each matching row
-- belongs to its first matching key, including coins without an app.
SELECT * FROM reservation INDEXED BY wallet_pending
WHERE ?1 IS NULL AND ?2 IS NOT NULL AND state = 'Pending' AND provider = ?2
UNION ALL
SELECT * FROM reservation
WHERE ?1 IS NULL AND ?3 IS NOT NULL AND app = ?3
AND (provider IS NOT ?2 OR state != 'Pending')
UNION ALL
SELECT * FROM reservation INDEXED BY wallet_signed_coin
WHERE ?1 IS NULL AND ?4 IS NOT NULL AND coin = ?4 AND signed IS NOT NULL
AND (provider IS NOT ?2 OR state != 'Pending')
AND (?3 IS NULL OR app IS NOT ?3);
