import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export const DB_PATH = process.env.BOARD_DB_PATH
  ? resolve(process.env.BOARD_DB_PATH)
  : resolve(root, "data", "board.sqlite");

export function openDb() {
  mkdirSync(dirname(DB_PATH), { recursive: true });
  const db = new DatabaseSync(DB_PATH);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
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
    CREATE INDEX IF NOT EXISTS replies_topic ON replies(topic_id, seq);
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
  `);
  return db;
}
