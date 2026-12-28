UPDATE completion SET result = substr(result, 1, length(result) / 2)
WHERE owner = ? AND network = ? AND operation = ?;
