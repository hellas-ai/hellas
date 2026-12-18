CREATE TRIGGER keep_base_update
BEFORE UPDATE ON pins
WHEN old.name = 'base'
BEGIN
SELECT raise(ABORT, 'unchanged pin written');
END;
