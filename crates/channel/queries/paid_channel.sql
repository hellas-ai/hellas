SELECT
    cursor_height,
    cursor_payload,
    client_signed,
    client_banked,
    client_unpaid,
    client_nonce,
    provider_signed,
    provider_banked,
    provider_unpaid,
    provider_nonce,
    pending_proposal,
    contest,
    close_intent,
    agreed_consent,
    close_prepared,
    close_responded,
    edge_consumed,
    settlement,
    client_violation,
    provider_violation
FROM paid_channel
WHERE chain = ? AND side = ? AND setup = ?
