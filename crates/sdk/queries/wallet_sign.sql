UPDATE reservation SET signed = ?
WHERE id = ? AND signed IS NULL AND approved IS NOT NULL AND state = 'Pending';
