CREATE TRIGGER reject_delete
BEFORE DELETE ON pins
BEGIN
SELECT raise(ABORT, 'injected');
END;
