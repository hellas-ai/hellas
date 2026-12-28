SELECT id, delegation FROM reservation
WHERE state = 'Pending' AND signed IS NULL;
