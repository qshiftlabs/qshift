-- scanner version and "no cryptography found" per history row, so the weekly changes can tell new scanner rules from code changes
ALTER TABLE tracker_history ADD COLUMN tool_version TEXT NOT NULL DEFAULT '';
ALTER TABLE tracker_history ADD COLUMN no_crypto INTEGER NOT NULL DEFAULT 0;
UPDATE tracker_history SET
  tool_version = (SELECT t.tool_version FROM tracker t WHERE t.project = tracker_history.project),
  no_crypto = (SELECT CASE WHEN t.critical + t.high + t.medium + t.ok + t.waiting + t.suppressed = 0 THEN 1 ELSE 0 END FROM tracker t WHERE t.project = tracker_history.project)
WHERE EXISTS (SELECT 1 FROM tracker t WHERE t.project = tracker_history.project AND t.scanned_at = tracker_history.scanned_at);
