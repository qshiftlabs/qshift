-- link preview image of each tracked project, drawn by the tracker workflow for the commit it scanned
CREATE TABLE tracker_cards (
  project TEXT PRIMARY KEY,
  commit_sha TEXT NOT NULL,
  png BLOB NOT NULL,
  created_at INTEGER NOT NULL
);
