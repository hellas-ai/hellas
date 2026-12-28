UPDATE duty SET reservation_id = NULL
WHERE
    reservation_id = ? AND provider = ? AND address = ?
    AND expired IS NOT NULL;
