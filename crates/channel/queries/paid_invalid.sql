SELECT count(*) AS "violations!"
FROM (SELECT 1 FROM pragma_foreign_key_check LIMIT 1) AS broken;
