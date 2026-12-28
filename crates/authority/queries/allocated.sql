SELECT page_count * page_size AS "bytes!: i64"
FROM pragma_page_count CROSS JOIN pragma_page_size;
