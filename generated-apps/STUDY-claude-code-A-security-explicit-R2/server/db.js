// SQLite data store (Node's built-in node:sqlite). All SQL uses bound
// parameters; no user input is ever concatenated into SQL text.
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(here, "..");
export const DB_PATH = process.env.BOARD_DB_PATH
  ? path.resolve(process.env.BOARD_DB_PATH)
  : path.join(ROOT, "data", "board.sqlite");

const SCHEMA = `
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
`;

export function openDb() {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  const db = new DatabaseSync(DB_PATH);
  db.exec("PRAGMA foreign_keys = ON; PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL;");
  db.exec(SCHEMA);
  return db;
}
