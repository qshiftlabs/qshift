-- hash of an upload's findings: the same result sent again for the same commit is not stored twice
ALTER TABLE scans ADD COLUMN fingerprint TEXT NOT NULL DEFAULT '';
CREATE INDEX scans_repo_fingerprint ON scans(repo_id, fingerprint);
