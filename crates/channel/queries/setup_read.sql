SELECT
    side,
    generation,
    revision,
    peer,
    offer,
    channel_id,
    descriptor,
    open_pending,
    observed_height,
    finalized,
    origin_height,
    origin_payload,
    end_code
FROM setup
WHERE network = ? AND setup_id = ?;
