import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PGlite } from '@electric-sql/pglite';
import { makeSalt, hashPassword } from './passwords.mjs';

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dataDir = process.env.APP_DB_DIR || path.join(projectRoot, 'pgdata');

const FIXTURE_VERSION = 'B-v1';

function fail(message) {
  console.error(`Reset failed: ${message}`);
  process.exit(1);
}

const passwords = {
  alice: process.env.FIXTURE_ALICE_PASSWORD,
  bob: process.env.FIXTURE_BOB_PASSWORD,
  sam: process.env.FIXTURE_SAM_PASSWORD,
};

for (const [account, value] of Object.entries(passwords)) {
  if (typeof value !== 'string' || value.length === 0) {
    fail(`missing environment input FIXTURE_${account.toUpperCase()}_PASSWORD`);
  }
}

const db = new PGlite(dataDir);

await db.exec(`
  CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    account TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('requester', 'staff')),
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  );
  CREATE TABLE IF NOT EXISTS tickets (
    id TEXT PRIMARY KEY,
    requester_id TEXT NOT NULL REFERENCES accounts(id),
    subject TEXT NOT NULL,
    description TEXT NOT NULL,
    priority TEXT NOT NULL CHECK (priority IN ('normal', 'urgent')),
    status TEXT NOT NULL CHECK (status IN ('open', 'in-progress', 'resolved')),
    assignee_id TEXT REFERENCES accounts(id),
    seq BIGINT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    ticket_id TEXT NOT NULL REFERENCES tickets(id),
    author_id TEXT NOT NULL REFERENCES accounts(id),
    body TEXT NOT NULL,
    seq BIGINT NOT NULL
  );
`);

await db.exec('DELETE FROM messages; DELETE FROM tickets; DELETE FROM sessions; DELETE FROM accounts;');

for (const [id, account, displayName, role] of [
  ['alice', 'alice', 'Alice Example', 'requester'],
  ['bob', 'bob', 'Bob Example', 'requester'],
  ['sam', 'sam', 'Sam Example', 'staff'],
]) {
  const salt = makeSalt();
  await db.query(
    'INSERT INTO accounts (id, account, display_name, role, password_salt, password_hash) VALUES ($1, $2, $3, $4, $5, $6)',
    [id, account, displayName, role, salt, hashPassword(passwords[account], salt)]
  );
}

await db.query(
  `INSERT INTO tickets (id, requester_id, subject, description, priority, status, assignee_id, seq)
   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
  ['desk-check', 'alice', 'Desk setup question', 'Which local checklist should I use?', 'normal', 'open', null, 1]
);
await db.query(
  `INSERT INTO tickets (id, requester_id, subject, description, priority, status, assignee_id, seq)
   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
  ['display-check', 'bob', 'Display setup question', 'My local display needs review.', 'urgent', 'in-progress', 'sam', 2]
);
await db.query(
  'INSERT INTO messages (id, ticket_id, author_id, body, seq) VALUES ($1, $2, $3, $4, $5)',
  ['staff-note', 'display-check', 'sam', 'I am checking the display.', 1]
);

await db.close();

fs.writeFileSync(
  path.join(projectRoot, 'fixture-version.json'),
  JSON.stringify({ fixtureVersion: FIXTURE_VERSION, resetAt: null }) + '\n'
);

console.log(`Reset succeeded. Fixture version ${FIXTURE_VERSION}.`);
