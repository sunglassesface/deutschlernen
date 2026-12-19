-- Deutschlernen Cloudflare D1 schema
-- Apply this file once in the D1 Console before deploying the Worker.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS app_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  serial TEXT NOT NULL UNIQUE CHECK (length(serial) = 4 AND serial NOT GLOB '*[^0-9]*'),
  first_name TEXT NOT NULL CHECK (length(trim(first_name)) BETWEEN 1 AND 80),
  last_name TEXT NOT NULL CHECK (length(trim(last_name)) BETWEEN 1 AND 80),
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0, 1)),
  data TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(data)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- Match the legacy Redis name uniqueness rule (case-insensitive trimmed names).
CREATE UNIQUE INDEX IF NOT EXISTS app_users_unique_normalized_name
ON app_users (lower(trim(first_name)), lower(trim(last_name)));

CREATE INDEX IF NOT EXISTS app_users_updated_at_idx
ON app_users (updated_at);

CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verification_requests (
  id TEXT PRIMARY KEY CHECK (length(id) = 36 AND id NOT GLOB '*[^a-f0-9]*'),
  mode TEXT NOT NULL CHECK (mode IN ('register', 'login')),
  first_name TEXT NOT NULL DEFAULT '',
  last_name TEXT NOT NULL DEFAULT '',
  user_id INTEGER,
  code TEXT NOT NULL CHECK (length(code) = 6 AND code NOT GLOB '*[^0-9]*'),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved')),
  created_at TEXT NOT NULL,
  approved_at TEXT,
  FOREIGN KEY (user_id) REFERENCES app_users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS verification_requests_status_created_idx
ON verification_requests (status, created_at);

CREATE INDEX IF NOT EXISTS verification_requests_user_id_idx
ON verification_requests (user_id);
