CREATE TRIGGER keep_base_delete
BEFORE DELETE ON pins
WHEN old.name = 'base'
BEGIN SELECT raise(ABORT, 'unchanged pin written'); END;
