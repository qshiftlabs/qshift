-- which upload key sent each scan, for the per-key rate limit and the audit trail
ALTER TABLE scans ADD COLUMN key_id TEXT;
CREATE INDEX scans_key_time ON scans (key_id, created_at) WHERE key_id IS NOT NULL;
