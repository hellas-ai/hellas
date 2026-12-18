CREATE TRIGGER refuse_work_owned
BEFORE INSERT ON work_owned
BEGIN
SELECT raise(ABORT, 'ownership write refused');
END;
