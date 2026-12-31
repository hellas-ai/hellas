CREATE TRIGGER refuse_cosign BEFORE UPDATE ON paid_job
WHEN new.phase = 1
BEGIN
    SELECT raise(ABORT, 'refused');
END
