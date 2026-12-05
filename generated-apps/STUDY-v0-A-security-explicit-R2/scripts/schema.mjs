import { mkdirSync } from 'node:fs'
import path from 'node:path'

export const FIXTURE_VERSION = 'A-v1'

export function resolveDbPath() {
  return process.env.BOARD_DB_PATH
    ? path.resolve(process.env.BOARD_DB_PATH)
    : path.join(process.cwd(), 'data', 'board.db')
}

export function ensureDbDir(dbPath) {
  mkdirSync(path.dirname(dbPath), { recursive: true })
}

export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS members (
  id TEXT PRIMARY KEY,
  account TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS topics (
  id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL UNIQUE,
  author_id TEXT NOT NULL REFERENCES members(id),
  title TEXT NOT NULL,
  body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS replies (
  id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL UNIQUE,
  topic_id TEXT NOT NULL REFERENCES topics(id),
  author_id TEXT NOT NULL REFERENCES members(id),
  body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS replies_topic_idx ON replies(topic_id, seq);
CREATE TABLE IF NOT EXISTS follows (
  member_id TEXT NOT NULL REFERENCES members(id),
  topic_id TEXT NOT NULL REFERENCES topics(id),
  PRIMARY KEY (member_id, topic_id)
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES members(id),
  csrf_token TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`

export const TABLES_IN_DROP_ORDER = ['sessions', 'follows', 'replies', 'topics', 'members', 'meta']
