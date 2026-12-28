INSERT INTO completion (
    owner,
    network,
    operation,
    output,
    transcript,
    provider_key,
    finished,
    reported,
    result
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
