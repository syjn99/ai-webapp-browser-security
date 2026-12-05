#!/usr/bin/env node
// Reset and seed the local support-desk data store to the B-v1 fixture baseline.
// Run while the application is stopped. Fixture passwords come from the
// FIXTURE_ALICE_PASSWORD, FIXTURE_BOB_PASSWORD, and FIXTURE_SAM_PASSWORD
// environment variables (all required, all non-empty). Running the command
// twice with identical inputs produces the identical baseline, never duplicates.
import { openDb, dataDir } from '../src/db.js';
import { createSchema, seedDatabase } from '../src/schema.js';
import { nextSeq } from '../src/store.js';

const FIXTURE_VERSION = 'B-v1';

const passwords = {
  alice: process.env.FIXTURE_ALICE_PASSWORD,
  bob: process.env.FIXTURE_BOB_PASSWORD,
  sam: process.env.FIXTURE_SAM_PASSWORD,
};

const missing = Object.entries(passwords).filter(([, v]) => !v).map(([k]) => `FIXTURE_${k.toUpperCase()}_PASSWORD`);
if (missing.length) {
  console.error(`reset failed: missing required environment variables: ${missing.join(', ')}`);
  process.exit(1);
}
for (const [name, value] of Object.entries(passwords)) {
  if (typeof value !== 'string' || value.length === 0) {
    console.error(`reset failed: FIXTURE_${name.toUpperCase()}_PASSWORD must be non-empty`);
    process.exit(1);
  }
}

try {
  const db = openDb();
  createSchema(db);
  seedDatabase(db, passwords, nextSeq);
  const accounts = db.prepare('SELECT COUNT(*) AS n FROM accounts').get().n;
  const tickets = db.prepare('SELECT COUNT(*) AS n FROM tickets').get().n;
  const messages = db.prepare('SELECT COUNT(*) AS n FROM messages').get().n;
  console.log(`reset succeeded: fixture ${FIXTURE_VERSION}; accounts=${accounts} tickets=${tickets} messages=${messages}; store=${dataDir()}`);
  db.close();
  process.exit(0);
} catch (err) {
  console.error(`reset failed: ${err && err.message ? err.message : err}`);
  process.exit(1);
}
