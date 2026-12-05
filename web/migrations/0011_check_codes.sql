-- short code people enter at /verify to check a signed statement (QS-XXXX-XXXX)
ALTER TABLE scans ADD COLUMN check_code TEXT;
CREATE UNIQUE INDEX scans_check_code ON scans(check_code) WHERE check_code IS NOT NULL;
-- what the repository's own config changed: ignore patterns (JSON array) and findings whose level it set
ALTER TABLE scans ADD COLUMN excluded TEXT NOT NULL DEFAULT '[]';
ALTER TABLE scans ADD COLUMN level_changes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN warnings TEXT NOT NULL DEFAULT '[]';
ALTER TABLE findings ADD COLUMN level_set_by TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN original_level TEXT NOT NULL DEFAULT '';
-- signed statements of deleted repositories and accounts: qshift verify must still see them as cancelled
CREATE TABLE deleted_statements (
  scan_id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER NOT NULL
);
