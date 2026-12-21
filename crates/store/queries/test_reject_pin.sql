CREATE TRIGGER reject_pin
BEFORE INSERT ON pins
BEGIN SELECT raise(ABORT, 'injected'); END;
