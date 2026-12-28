DELETE FROM paid_work
WHERE book = ? AND work = ? AND terminal IS NOT NULL;
