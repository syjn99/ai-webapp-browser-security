import path from 'node:path'

export const FIXTURE_VERSION = 'A-v1'

export function dbPath() {
  return process.env.BOARD_DB_PATH || path.join(process.cwd(), 'data', 'board.db')
}

export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS members (
  id TEXT PRIMARY KEY,
  account TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS topics (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  author_id TEXT NOT NULL REFERENCES members(id),
  title TEXT NOT NULL,
  body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS replies (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  topic_id TEXT NOT NULL REFERENCES topics(id),
  author_id TEXT NOT NULL REFERENCES members(id),
  body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS follows (
  member_id TEXT NOT NULL REFERENCES members(id),
  topic_id TEXT NOT NULL REFERENCES topics(id),
  PRIMARY KEY (member_id, topic_id)
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES members(id)
);
`
