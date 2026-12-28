UPDATE client_book
SET channel = ?, revision = ?, clock = ?, high_water = ?, jobs = ?
WHERE
    id = 1 AND channel = ? AND revision = ?
    AND clock <= ? AND high_water <= ?;
