SELECT count(*) AS "live!" FROM reservation
WHERE app IS NOT NULL AND state IN ('Pending', 'Offered');
