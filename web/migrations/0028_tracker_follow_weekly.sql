-- followers can also ask for a short weekly summary of what changed in the projects they follow
ALTER TABLE tracker_follows ADD COLUMN weekly INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tracker_follows ADD COLUMN weekly_sent_at INTEGER;
CREATE INDEX tracker_follows_weekly ON tracker_follows(weekly, weekly_sent_at);
