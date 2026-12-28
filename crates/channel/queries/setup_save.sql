UPDATE setup
SET
    generation = ?,
    revision = ?,
    peer = ?,
    offer = ?,
    channel_id = ?,
    descriptor = ?,
    open_pending = ?,
    observed_height = ?,
    finalized = ?,
    origin_height = ?,
    origin_payload = ?,
    end_code = ?
WHERE network = ? AND setup_id = ? AND side = ? AND generation = ?;
