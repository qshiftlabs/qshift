-- verified = the QShift Labs workflow scanned the commit on a GitHub machine (checked by GitHub's token);
-- self-reported = the owner ran the scan and uploaded the result
ALTER TABLE scans ADD COLUMN assurance TEXT NOT NULL DEFAULT 'self-reported';
-- the repository a verified scan came from
ALTER TABLE scans ADD COLUMN source_url TEXT NOT NULL DEFAULT '';
