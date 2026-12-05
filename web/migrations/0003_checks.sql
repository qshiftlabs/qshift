-- free public server checks (/check): one row per probe run, reused for an hour per target and profile
CREATE TABLE checks (
  id TEXT PRIMARY KEY,
  target TEXT NOT NULL,
  profile TEXT NOT NULL DEFAULT 'cnsa2',
  created_at INTEGER NOT NULL,
  ip_hash TEXT NOT NULL,
  grade TEXT,
  error TEXT,
  result TEXT
);
CREATE INDEX checks_target ON checks (target, profile, created_at);
CREATE INDEX checks_ip ON checks (ip_hash, created_at);
CREATE INDEX checks_time ON checks (created_at);
