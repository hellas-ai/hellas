SELECT id FROM operation
WHERE
    owner = ? AND network = ? AND provider = ?
    AND selector = ? AND funding IS NULL;
