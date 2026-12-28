INSERT INTO reservation (
    id, app, provider, requested, approved, coin, inputs, delegation,
    change_value, floor_height, floor_payload, signed, state
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
