SELECT
    (SELECT count(*) FROM operation) AS "operations!: i64",
    (SELECT count(*) FROM completion) AS "completions!: i64";
