UPDATE duty SET expired = ?
WHERE setup = ? AND channel IS NULL AND expired IS NULL;
