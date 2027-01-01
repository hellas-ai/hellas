SELECT
    reservation AS "reservation!",
    split,
    setup AS "setup!"
FROM paid_funding
WHERE
    chain = ?
    AND owner = ?
    AND signer = ?
    AND reservation IS NOT NULL
    AND setup IS NOT NULL
ORDER BY setup
