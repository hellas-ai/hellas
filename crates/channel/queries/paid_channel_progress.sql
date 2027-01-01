SELECT
    cursor_height,
    settlement
FROM paid_channel
WHERE chain = ? AND side = ? AND setup = ?
