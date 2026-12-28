INSERT INTO wallet (singleton, chain_key, network, principal, delegate)
SELECT
    1 AS singleton,
    ? AS chain_key,
    ? AS network,
    ? AS principal,
    ? AS delegate
WHERE
    NOT EXISTS (SELECT 1 FROM wallet) AND NOT EXISTS (SELECT 1 FROM reservation)
    AND NOT EXISTS (SELECT 1 FROM duty);
