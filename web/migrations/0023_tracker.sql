-- open-source tracker: latest weekly scan of each public project, and a short grade history
CREATE TABLE tracker (
  project TEXT PRIMARY KEY,
  commit_sha TEXT NOT NULL,
  scanned_at INTEGER NOT NULL,
  tool_version TEXT NOT NULL DEFAULT '',
  files INTEGER NOT NULL DEFAULT 0,
  languages TEXT NOT NULL DEFAULT '',
  profile TEXT NOT NULL DEFAULT 'cnsa2',
  grade TEXT NOT NULL,
  critical INTEGER NOT NULL DEFAULT 0,
  high INTEGER NOT NULL DEFAULT 0,
  medium INTEGER NOT NULL DEFAULT 0,
  ok INTEGER NOT NULL DEFAULT 0,
  waiting INTEGER NOT NULL DEFAULT 0,
  suppressed INTEGER NOT NULL DEFAULT 0,
  -- findings grouped by rule and algorithm, JSON
  groups TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE tracker_history (
  project TEXT NOT NULL,
  scanned_at INTEGER NOT NULL,
  commit_sha TEXT NOT NULL,
  grade TEXT NOT NULL,
  critical INTEGER NOT NULL DEFAULT 0,
  high INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (project, scanned_at)
);
