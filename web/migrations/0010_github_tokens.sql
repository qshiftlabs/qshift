-- GitHub tokens already used for a verified upload, so one cannot be sent twice
CREATE TABLE github_tokens (
  jti TEXT PRIMARY KEY,
  exp INTEGER NOT NULL
);
