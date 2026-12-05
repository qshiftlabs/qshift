-- who asked for a sign-in link (hashed, IPv6 by /64), for the per-visitor and overall mail limits
ALTER TABLE login_links ADD COLUMN ip_hash TEXT NOT NULL DEFAULT '';
CREATE INDEX login_links_ip ON login_links(ip_hash, created_at);
CREATE INDEX login_links_created ON login_links(created_at);
-- what a mail was about (a repo id for badge reminders), so reminders go out per repository
ALTER TABLE mail_log ADD COLUMN ref TEXT NOT NULL DEFAULT '';
CREATE INDEX mail_log_to_kind ON mail_log(to_addr, kind);
CREATE INDEX audit_log_target ON audit_log(target);
CREATE INDEX audit_log_actor ON audit_log(actor_user_id);
CREATE INDEX sessions_expires ON sessions(expires_at);
CREATE INDEX deleted_statements_created ON deleted_statements(created_at);
-- signed documents kept for a few minutes, so a busy GET does not sign every time
CREATE TABLE signed_cache (
  name TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
