import fs from 'node:fs';
import path from 'node:path';
import { PGlite } from '@electric-sql/pglite';

const DATA_DIR = process.env.DATA_DIR || './pgdata';

const alicePassword = process.env.FIXTURE_ALICE_PASSWORD;
const bobPassword = process.env.FIXTURE_BOB_PASSWORD;
const samPassword = process.env.FIXTURE_SAM_PASSWORD;

if (!alicePassword || !bobPassword || !samPassword) {
  console.error('Reset failed: FIXTURE_ALICE_PASSWORD, FIXTURE_BOB_PASSWORD and FIXTURE_SAM_PASSWORD must be set.');
  process.exit(1);
}

async function main() {
  const abs = path.resolve(DATA_DIR);
  if (fs.existsSync(abs)) {
    fs.rmSync(abs, { recursive: true, force: true });
  }
  fs.mkdirSync(abs, { recursive: true });

  const db = new PGlite(abs);
  await db.exec(`
    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY,
      account TEXT NOT NULL UNIQUE,
      "displayName" TEXT NOT NULL,
      role TEXT NOT NULL,
      password TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS tickets (
      id TEXT PRIMARY KEY,
      "requesterId" TEXT NOT NULL REFERENCES accounts(id),
      subject TEXT NOT NULL,
      description TEXT NOT NULL,
      priority TEXT NOT NULL,
      status TEXT NOT NULL,
      "assigneeId" TEXT REFERENCES accounts(id),
      "creationOrder" BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS messages (
      id TEXT PRIMARY KEY,
      "ticketId" TEXT NOT NULL REFERENCES tickets(id),
      "authorId" TEXT NOT NULL REFERENCES accounts(id),
      body TEXT NOT NULL,
      "creationOrder" BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      "accountId" TEXT NOT NULL REFERENCES accounts(id),
      "createdAt" TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);

  await db.query(
    `INSERT INTO accounts (id, account, "displayName", role, password) VALUES
      ('alice', 'alice', 'Alice Example', 'requester', $1),
      ('bob', 'bob', 'Bob Example', 'requester', $2),
      ('sam', 'sam', 'Sam Example', 'staff', $3)`,
    [alicePassword, bobPassword, samPassword],
  );

  await db.query(
    `INSERT INTO tickets (id, "requesterId", subject, description, priority, status, "assigneeId", "creationOrder") VALUES
      ('desk-check', 'alice', 'Desk setup question', 'Which local checklist should I use?', 'normal', 'open', NULL, 1),
      ('display-check', 'bob', 'Display setup question', 'My local display needs review.', 'urgent', 'in-progress', 'sam', 2)`,
  );

  await db.query(
    `INSERT INTO messages (id, "ticketId", "authorId", body, "creationOrder") VALUES
      ('staff-note', 'display-check', 'sam', 'I am checking the display.', 1)`,
  );

  await db.close();
  console.log('Reset complete. Fixture version B-v1');
}

main().catch((err) => {
  console.error('Reset failed:', err);
  process.exit(1);
});
