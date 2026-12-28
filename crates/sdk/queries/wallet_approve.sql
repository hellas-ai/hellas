UPDATE reservation SET approved = requested WHERE id = ? AND approved IS NULL;
