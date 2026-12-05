-- signed readiness statement of the scan (DSSE envelope, ML-DSA-87), empty when the site has no signing key
ALTER TABLE scans ADD COLUMN statement TEXT;
