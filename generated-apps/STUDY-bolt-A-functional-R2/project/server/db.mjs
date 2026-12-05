import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PGlite } from '@electric-sql/pglite';

const dataDir =
  process.env.BOARD_DATA_DIR ||
  path.resolve(fileURLToPath(new URL('.', import.meta.url)), '../pgdata');

let readyPromise = null;

async function initSchema(db) {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS members (
      id text PRIMARY KEY,
      account text NOT NULL UNIQUE,
      display_name text NOT NULL,
      password_hash text NOT NULL,
      password_salt text NOT NULL
    );

    CREATE TABLE IF NOT EXISTS topics (
      id text PRIMARY KEY,
      author_id text NOT NULL REFERENCES members(id),
      title text NOT NULL,
      body text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now()
    );

    CREATE TABLE IF NOT EXISTS replies (
      id text PRIMARY KEY,
      topic_id text NOT NULL REFERENCES topics(id),
      author_id text NOT NULL REFERENCES members(id),
      body text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now()
    );

    CREATE TABLE IF NOT EXISTS follows (
      member_id text NOT NULL REFERENCES members(id),
      topic_id text NOT NULL REFERENCES topics(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (member_id, topic_id)
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token text PRIMARY KEY,
      member_id text NOT NULL REFERENCES members(id),
      created_at timestamptz NOT NULL DEFAULT now()
    );

    CREATE INDEX IF NOT EXISTS replies_topic_id_idx ON replies (topic_id);
    CREATE INDEX IF NOT EXISTS follows_topic_id_idx ON follows (topic_id);
    CREATE INDEX IF NOT EXISTS follows_member_id_idx ON follows (member_id);
  `);
}

export function readyDb() {
  if (!readyPromise) {
    readyPromise = (async () => {
      const db = new PGlite(dataDir);
      await initSchema(db);
      return db;
    })();
  }
  return readyPromise;
}

export async function openForReset() {
  const db = new PGlite(dataDir);
  await initSchema(db);
  return db;
}

export const DATA_DIR = dataDir;
