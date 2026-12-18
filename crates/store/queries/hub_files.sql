SELECT repo, revision, path
FROM hub_files
WHERE object = ? AND size = ?
ORDER BY repo, revision, path;
