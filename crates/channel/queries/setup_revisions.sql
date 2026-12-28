SELECT revision, predecessor, bundle
FROM setup_revision
WHERE network = ? AND setup_id = ?
ORDER BY revision;
