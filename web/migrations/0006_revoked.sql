-- set when the owner cancels the scan's signed statement; listed in /.well-known/qshift-revoked.json until it expires
ALTER TABLE scans ADD COLUMN revoked_at INTEGER;
CREATE INDEX scans_revoked ON scans (revoked_at) WHERE revoked_at IS NOT NULL;
