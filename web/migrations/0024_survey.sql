-- Monthly statistics of the top sites: one run per month, only totals are kept once it is done.
CREATE TABLE survey_runs (
  month TEXT PRIMARY KEY,
  list_id TEXT NOT NULL,
  total INTEGER NOT NULL,
  next_index INTEGER NOT NULL DEFAULT 0,
  started_at INTEGER NOT NULL,
  finished_at INTEGER,
  stats TEXT
);

-- one row per site while a run is going; deleted when the run's totals are stored
CREATE TABLE survey_sites (
  month TEXT NOT NULL,
  idx INTEGER NOT NULL,
  state TEXT NOT NULL,
  pq TEXT,
  tls13 INTEGER,
  old_tls INTEGER,
  rsa_kex INTEGER,
  weak_cipher INTEGER,
  cert_key TEXT,
  grade TEXT,
  PRIMARY KEY (month, idx)
);
