-- quantum-vulnerable findings nobody can fix yet (public CA certificates, SSH host keys): listed, not graded
ALTER TABLE findings ADD COLUMN waiting_on TEXT NOT NULL DEFAULT '';
ALTER TABLE scans ADD COLUMN waiting INTEGER NOT NULL DEFAULT 0;
