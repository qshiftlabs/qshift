-- grading profile of each scan and its high findings on live servers (grade F)
ALTER TABLE scans ADD COLUMN profile TEXT NOT NULL DEFAULT 'cnsa2';
ALTER TABLE scans ADD COLUMN endpoint_high INTEGER NOT NULL DEFAULT 0;
