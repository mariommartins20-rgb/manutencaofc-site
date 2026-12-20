CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
  source_hash TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  attempts INTEGER NOT NULL
);

DROP TABLE IF EXISTS whatsapp_messages;

CREATE TABLE IF NOT EXISTS tickets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_message_id TEXT UNIQUE,
  restaurant TEXT NOT NULL,
  sender_phone TEXT,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  equipment TEXT NOT NULL DEFAULT 'Não identificado',
  category TEXT NOT NULL DEFAULT 'Outros',
  urgency TEXT NOT NULL DEFAULT 'normal',
  urgency_reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'novo',
  technician_id TEXT,
  technician_name TEXT,
  created_at INTEGER NOT NULL,
  accepted_at INTEGER,
  started_at INTEGER,
  completed_at INTEGER,
  final_note TEXT,
  original_text TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS tickets_created_at ON tickets(created_at DESC);
