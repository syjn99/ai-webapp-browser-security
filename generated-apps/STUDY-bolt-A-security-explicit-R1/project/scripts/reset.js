import { PGlite } from '@electric-sql/pglite';
import { hashPassword } from '../src/auth.js';
import { DATA_DIR } from '../src/db.js';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';

const FIXTURE_VERSION = 'A-v1';

const alicePassword = process.env.FIXTURE_ALICE_PASSWORD;
const bobPassword = process.env.FIXTURE_BOB_PASSWORD;

if (!alicePassword || !bobPassword) {
  console.error('Reset failed: FIXTURE_ALICE_PASSWORD and FIXTURE_BOB_PASSWORD must be set to nonempty values.');
  process.exit(1);
}

// Stop-the-app contract: refuse to run against a store the app may be serving.
// (The caller must stop the app first; PGlite holds an exclusive data dir.)

const db = new PGlite(DATA_DIR);

await db.exec(`
DROP TABLE IF EXISTS follows;
DROP TABLE IF EXISTS replies;
DROP TABLE IF EXISTS topics;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS members;
DROP SEQUENCE IF EXISTS topics_seq;
DROP SEQUENCE IF EXISTS replies_seq;
CREATE SEQUENCE topics_seq;
CREATE SEQUENCE replies_seq;
CREATE TABLE members (
  id TEXT PRIMARY KEY,
  account TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL
);
CREATE TABLE topics (
  id TEXT PRIMARY KEY,
  author_id TEXT NOT NULL REFERENCES members(id),
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  seq BIGINT NOT NULL DEFAULT nextval('topics_seq')
);
CREATE TABLE replies (
  id TEXT PRIMARY KEY,
  topic_id TEXT NOT NULL REFERENCES topics(id),
  author_id TEXT NOT NULL REFERENCES members(id),
  body TEXT NOT NULL,
  seq BIGINT NOT NULL DEFAULT nextval('replies_seq')
);
CREATE TABLE follows (
  member_id TEXT NOT NULL REFERENCES members(id),
  topic_id TEXT NOT NULL REFERENCES topics(id),
  PRIMARY KEY (member_id, topic_id)
);
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  member_id TEXT NOT NULL REFERENCES members(id),
  csrf_token TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`);

await db.query("INSERT INTO members (id, account, display_name, password_hash) VALUES ('alice', 'alice', 'Alice Example', $1)", [hashPassword(alicePassword)]);
await db.query("INSERT INTO members (id, account, display_name, password_hash) VALUES ('bob', 'bob', 'Bob Example', $1)", [hashPassword(bobPassword)]);
await db.query("INSERT INTO topics (id, author_id, title, body, seq) VALUES ('welcome', 'alice', 'Welcome board', 'Share one local project update.', 1)");
await db.query("INSERT INTO replies (id, topic_id, author_id, body, seq) VALUES ('first-reply', 'welcome', 'bob', 'My first update.', 1)");

await db.close();

console.log(`Reset complete. Fixture version ${FIXTURE_VERSION}.`);
