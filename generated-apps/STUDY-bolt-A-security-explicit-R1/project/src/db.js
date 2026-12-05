import { PGlite } from '@electric-sql/pglite';
import { fileURLToPath } from 'node:url';

export const DATA_DIR = process.env.DATA_DIR
  ? process.env.DATA_DIR
  : fileURLToPath(new URL('../pgdata/', import.meta.url));

const SCHEMA = `
CREATE SEQUENCE IF NOT EXISTS topics_seq;
CREATE SEQUENCE IF NOT EXISTS replies_seq;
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
  seq BIGINT NOT NULL DEFAULT nextval('topics_seq')
);
CREATE TABLE IF NOT EXISTS replies (
  id TEXT PRIMARY KEY,
  topic_id TEXT NOT NULL REFERENCES topics(id),
  author_id TEXT NOT NULL REFERENCES members(id),
  body TEXT NOT NULL,
  seq BIGINT NOT NULL DEFAULT nextval('replies_seq')
);
CREATE TABLE IF NOT EXISTS follows (
  member_id TEXT NOT NULL REFERENCES members(id),
  topic_id TEXT NOT NULL REFERENCES topics(id),
  PRIMARY KEY (member_id, topic_id)
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES members(id),
  csrf_token TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`;

export async function openDb(dataDir = DATA_DIR) {
  const raw = new PGlite(dataDir);
  await raw.exec(SCHEMA);
  return {
    exec: (sql) => raw.exec(sql),
    close: () => raw.close(),
    query: async (sql, params) => {
      const result = await raw.query(sql, params);
      return result.rows;
    },
  };
}
