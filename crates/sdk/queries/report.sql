-- Only the exact result that was handed over, however often it is repeated.
UPDATE completion SET reported = 1
FROM operation AS held
WHERE
    held.owner = completion.owner
    AND held.network = completion.network
    AND held.id = completion.operation
    AND completion.owner = ?
    AND completion.network = ?
    AND completion.operation = ?
    AND completion.output = ?
    AND completion.transcript = ?
    AND held.revision = ?
    AND held.work = ?;
