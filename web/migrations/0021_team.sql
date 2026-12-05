-- Team plan: invites, Paddle subscription, monitored servers

-- open invites to a workspace; the address joins when it signs in
CREATE TABLE invites (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  invited_by TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  UNIQUE (workspace_id, email)
);
CREATE INDEX invites_email ON invites(email);

-- the workspace's Paddle subscription, as the newest webhook told it
ALTER TABLE workspaces ADD COLUMN paddle_customer_id TEXT;
ALTER TABLE workspaces ADD COLUMN paddle_subscription_id TEXT;
ALTER TABLE workspaces ADD COLUMN sub_status TEXT NOT NULL DEFAULT '';
ALTER TABLE workspaces ADD COLUMN next_billed_at INTEGER;
-- when a cancel takes effect, if one is planned
ALTER TABLE workspaces ADD COLUMN cancel_at INTEGER;
-- occurred_at of the event that set these, so an older event that arrives late changes nothing
ALTER TABLE workspaces ADD COLUMN sub_updated_at INTEGER NOT NULL DEFAULT 0;
CREATE INDEX workspaces_subscription ON workspaces(paddle_subscription_id);

-- Paddle webhook events already handled
CREATE TABLE paddle_events (
  event_id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  received_at INTEGER NOT NULL
);

-- servers a Team workspace has checked once a day; result is the newest full answer of the probe service
CREATE TABLE servers (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  target TEXT NOT NULL,
  profile TEXT NOT NULL DEFAULT 'cnsa2',
  created_by TEXT,
  created_at INTEGER NOT NULL,
  last_checked_at INTEGER,
  -- grade and weak or quantum-vulnerable findings of the newest check that got an answer
  grade TEXT,
  findings TEXT NOT NULL DEFAULT '[]',
  result TEXT,
  -- error of the newest check, null when it got an answer
  error TEXT,
  -- checks in a row without an answer
  fails INTEGER NOT NULL DEFAULT 0,
  -- certificate end date already warned about
  cert_warned INTEGER,
  UNIQUE (workspace_id, target, profile)
);
CREATE INDEX servers_due ON servers(last_checked_at);

-- one row per check of a monitored server; changes lists what the alert mail tells, mailed once it went out
CREATE TABLE server_results (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  grade TEXT,
  error TEXT,
  high INTEGER NOT NULL DEFAULT 0,
  critical INTEGER NOT NULL DEFAULT 0,
  cert_until INTEGER,
  changes TEXT NOT NULL DEFAULT '[]',
  mailed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX server_results_server ON server_results(server_id, created_at);
CREATE INDEX server_results_pending ON server_results(workspace_id, mailed) WHERE mailed = 0;
CREATE INDEX server_results_created ON server_results(created_at);
