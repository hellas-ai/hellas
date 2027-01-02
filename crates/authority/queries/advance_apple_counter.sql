INSERT INTO apple_open_counter (credential, counter)
VALUES (?, ?)
ON CONFLICT (credential) DO UPDATE SET counter = excluded.counter
WHERE excluded.counter > apple_open_counter.counter
