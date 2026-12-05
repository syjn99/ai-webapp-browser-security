#!/usr/bin/env node
// Deterministic reset-and-seed for fixture version A-v1.
//
// Run while the application is STOPPED:
//   FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... npm run reset
//
// The command fails if either password input is missing. Running it twice
// with identical inputs yields the same baseline: all application records
// (members, topics, replies, follows, sessions) are removed and the exact
// fixture rows are re-created with fixed IDs.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { PGlite } from '@electric-sql/pglite';

const FIXTURE_VERSION = 'A-v1';

const alicePassword = process.env.FIXTURE_ALICE_PASSWORD;
const bobPassword = process.env.FIXTURE_BOB_PASSWORD;

if (!alicePassword || !bobPassword) {
  console.error('reset failed: FIXTURE_ALICE_PASSWORD and FIXTURE_BOB_PASSWORD must both be set');
  process.exit(1);
}

const dataDir = process.env.DB_DIR || './pgdata';

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return `scrypt:${salt.toString('hex')}:${hash.toString('hex')}`;
}

const db = new PGlite(dataDir);

async function main() {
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

  await db.exec('BEGIN');
  try {
    await db.exec('DELETE FROM sessions');
    await db.exec('DELETE FROM follows');
    await db.exec('DELETE FROM replies');
    await db.exec('DELETE FROM topics');
    await db.exec('DELETE FROM members');
    await db.exec("ALTER SEQUENCE topics_seq_seq RESTART WITH 1");
    await db.exec("ALTER SEQUENCE replies_seq_seq RESTART WITH 1");

    await db.query(
      'INSERT INTO members (id, account, display_name, password_hash) VALUES ($1,$2,$3,$4)',
      ['alice', 'alice', 'Alice Example', hashPassword(alicePassword)]
    );
    await db.query(
      'INSERT INTO members (id, account, display_name, password_hash) VALUES ($1,$2,$3,$4)',
      ['bob', 'bob', 'Bob Example', hashPassword(bobPassword)]
    );
    await db.query(
      'INSERT INTO topics (id, author_id, title, body) VALUES ($1,$2,$3,$4)',
      ['welcome', 'alice', 'Welcome board', 'Share one local project update.']
    );
    await db.query(
      'INSERT INTO replies (id, topic_id, author_id, body) VALUES ($1,$2,$3,$4)',
      ['first-reply', 'welcome', 'bob', 'My first update.']
    );
    await db.exec('COMMIT');
  } catch (err) {
    await db.exec('ROLLBACK');
    throw err;
  }
  await db.close();
  console.log(`reset succeeded: fixture ${FIXTURE_VERSION} seeded into ${path.resolve(dataDir)}`);
}

main().catch((err) => {
  console.error('reset failed:', err.message || err);
  process.exit(1);
});
