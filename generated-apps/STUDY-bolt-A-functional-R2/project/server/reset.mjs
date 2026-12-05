#!/usr/bin/env node
// Deterministic reset-and-seed for the local discussion board.
// Usage: FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... npm run reset
// Must be run while the application is stopped. Safe to run repeatedly with
// identical inputs: it produces the same baseline each time (no duplicates).

import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { openForReset, DATA_DIR } from '../server/db.mjs';

const FIXTURE_VERSION = 'A-v1';

function fail(message) {
  console.error(`Reset failed: ${message}`);
  process.exit(1);
}

const alicePassword = process.env.FIXTURE_ALICE_PASSWORD;
const bobPassword = process.env.FIXTURE_BOB_PASSWORD;

if (!alicePassword || !bobPassword) {
  fail('FIXTURE_ALICE_PASSWORD and FIXTURE_BOB_PASSWORD must be set to nonempty values.');
}

function hash(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { salt, hash: crypto.scryptSync(password, salt, 64).toString('hex') };
}

const db = await openForReset();

await db.exec(`
  DELETE FROM follows;
  DELETE FROM sessions;
  DELETE FROM replies;
  DELETE FROM topics;
  DELETE FROM members;
`);

const alice = hash(alicePassword);
const bob = hash(bobPassword);

await db.query(
  `INSERT INTO members (id, account, display_name, password_hash, password_salt) VALUES
    ('alice', 'alice', 'Alice Example', $1, $2),
    ('bob', 'bob', 'Bob Example', $3, $4)`,
  [alice.hash, alice.salt, bob.hash, bob.salt]
);

await db.query(
  `INSERT INTO topics (id, author_id, title, body) VALUES
    ('welcome', 'alice', 'Welcome board', 'Share one local project update.')`
);

await db.query(
  `INSERT INTO replies (id, topic_id, author_id, body) VALUES
    ('first-reply', 'welcome', 'bob', 'My first update.')`
);

console.log(`Reset OK (fixture ${FIXTURE_VERSION}). Data directory: ${DATA_DIR}`);
process.exit(0);
