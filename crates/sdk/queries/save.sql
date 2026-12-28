UPDATE operation SET
    revision = revision + 1,
    generation = ?,
    bound = ?,
    funding = ?,
    channel = ?,
    setup = ?,
    nonce = ?,
    request = ?,
    authorization = ?,
    work = ?,
    disposition = ?,
    payment_pending = ?
WHERE owner = ? AND network = ? AND id = ? AND revision = ?;
