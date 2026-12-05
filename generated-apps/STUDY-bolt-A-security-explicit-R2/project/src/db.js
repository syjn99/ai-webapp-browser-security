import crypto from 'node:crypto';
import { PGlite } from '@electric-sql/pglite';

const dataDir = process.env.DB_DIR || './pgdata';
export const db = new PGlite(dataDir);

export async function initDb() {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS members (
      id TEXT PRIMARY KEY,
      account TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS topics (
      id TEXT PRIMARY KEY,
      author_id TEXT NOT NULL REFERENCES members(id),
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      seq BIGSERIAL
    );
    CREATE TABLE IF NOT EXISTS replies (
      id TEXT PRIMARY KEY,
      topic_id TEXT NOT NULL REFERENCES topics(id),
      author_id TEXT NOT NULL REFERENCES members(id),
      body TEXT NOT NULL,
      seq BIGSERIAL
    );
    CREATE TABLE IF NOT EXISTS follows (
      member_id TEXT NOT NULL REFERENCES members(id),
      topic_id TEXT NOT NULL REFERENCES topics(id),
      PRIMARY KEY (member_id, topic_id)
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      member_id TEXT NOT NULL REFERENCES members(id),
      csrf_token TEXT NOT NULL
    );
  `);
}

export function newId() {
  return crypto.randomUUID();
}
