-- check codes of deleted statements, so the verify page can say cancelled instead of unknown
ALTER TABLE deleted_statements ADD COLUMN check_code TEXT NOT NULL DEFAULT '';
CREATE INDEX deleted_statements_code ON deleted_statements (check_code);
