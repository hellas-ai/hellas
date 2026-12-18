CREATE TRIGGER keep_base_insert
BEFORE INSERT ON pins
WHEN new.name = 'base'
BEGIN
SELECT raise(ABORT, 'unchanged pin written');
END;
