SELECT (page_count - freelist_count) * page_size AS "bytes!: i64"
FROM pragma_page_count
CROSS JOIN pragma_freelist_count
CROSS JOIN pragma_page_size;
