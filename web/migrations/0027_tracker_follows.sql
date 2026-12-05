-- people who asked for a mail when the grade of a tracked project changes (double opt-in), and the mails waiting to go out
CREATE TABLE tracker_follows (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  project TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  confirmed_at INTEGER,
  ip_hash TEXT NOT NULL DEFAULT '',
  UNIQUE (email, project)
);
CREATE INDEX tracker_follows_project ON tracker_follows(project, confirmed_at);
CREATE INDEX tracker_follows_created ON tracker_follows(created_at);

CREATE TABLE tracker_alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  follow_id TEXT NOT NULL,
  project TEXT NOT NULL,
  from_grade TEXT NOT NULL,
  to_grade TEXT NOT NULL,
  new_rules TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  sent_at INTEGER
);
CREATE INDEX tracker_alerts_unsent ON tracker_alerts(sent_at, id);
