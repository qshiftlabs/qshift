-- servers whose owners asked not to be checked: a host name (covers its subdomains) or an IP address or range
CREATE TABLE optouts (
  value TEXT PRIMARY KEY,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
