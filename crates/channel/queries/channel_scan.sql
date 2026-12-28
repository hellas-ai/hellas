-- Drive discovery from books, including those whose setup is missing.
SELECT
    b.book,
    b.network,
    b.side,
    b.origin_height,
    s.origin_height AS "setup_height?",
    s.descriptor AS "descriptor?"
FROM paid_book AS b
LEFT JOIN setup AS s
    ON
        b.network = s.network
        AND b.setup_id = s.setup_id
        AND b.side = s.side
        AND b.book = s.channel_id
ORDER BY b.book;
