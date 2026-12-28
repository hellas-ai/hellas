SELECT count(*) AS "broken!" FROM (
    SELECT 1 FROM reservation AS r
    WHERE
        (SELECT count(*) FROM coin_claim AS c WHERE c.reservation_id = r.id)
        != CASE
            WHEN
                r.state IN ('Pending', 'Offered')
                THEN 1 + length(r.inputs) / 32
            ELSE 0
        END
        OR EXISTS (
            SELECT 1 FROM coin_claim AS c
            WHERE
                c.reservation_id = r.id AND c.coin NOT IN (
                    r.coin, substr(r.inputs, 1, 32), substr(r.inputs, 33, 32),
                    substr(r.inputs, 65, 32), substr(r.inputs, 97, 32),
                    substr(r.inputs, 129, 32), substr(r.inputs, 161, 32),
                    substr(r.inputs, 193, 32), substr(r.inputs, 225, 32)
                )
        )
    LIMIT 1
) AS defects;
