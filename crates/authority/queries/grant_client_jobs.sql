SELECT work, authorization, selection, client_signature, provider_signature
FROM grant_client_job
WHERE channel = ?;
