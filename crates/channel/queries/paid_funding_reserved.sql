SELECT EXISTS(
    SELECT 1 FROM paid_funding
    WHERE chain = ? AND owner = ? AND signer = ? AND reservation = ?
) AS "reserved: bool"
