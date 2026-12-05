-- visitor and usage counts per day, no cookies: name is views, visitors, ref, check, report, verify or statement
CREATE TABLE stat_counts (
  day INTEGER NOT NULL,
  name TEXT NOT NULL,
  key TEXT NOT NULL DEFAULT '',
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, name, key)
);
-- daily visitor codes, kept two days only: a code changes every day and cannot be traced back
CREATE TABLE stat_visitors (
  day INTEGER NOT NULL,
  hash TEXT NOT NULL,
  PRIMARY KEY (day, hash)
);
