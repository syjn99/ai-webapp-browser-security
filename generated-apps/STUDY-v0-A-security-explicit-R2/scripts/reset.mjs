#!/usr/bin/env node
// Deterministic reset-and-seed for fixture A-v1. Run while the application is stopped.
import { DatabaseSync } from 'node:sqlite'
import { FIXTURE_VERSION, SCHEMA_SQL, TABLES_IN_DROP_ORDER, ensureDbDir, resolveDbPath } from './schema.mjs'
import { hashPassword } from './password.mjs'

function fail(message) {
  console.error(`Reset FAILED (fixture ${FIXTURE_VERSION}): ${message}`)
  process.exit(1)
}

const alicePassword = process.env.FIXTURE_ALICE_PASSWORD
const bobPassword = process.env.FIXTURE_BOB_PASSWORD
if (!alicePassword) fail('FIXTURE_ALICE_PASSWORD is missing or empty')
if (!bobPassword) fail('FIXTURE_BOB_PASSWORD is missing or empty')

const dbPath = resolveDbPath()
let db
try {
  ensureDbDir(dbPath)
  db = new DatabaseSync(dbPath)
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = OFF;')
  db.exec('BEGIN IMMEDIATE')
  for (const table of TABLES_IN_DROP_ORDER) db.exec(`DROP TABLE IF EXISTS ${table}`)
  db.exec(SCHEMA_SQL)

  const insertMember = db.prepare(
    'INSERT INTO members (id, account, display_name, password_hash) VALUES (?, ?, ?, ?)',
  )
  insertMember.run('alice', 'alice', 'Alice Example', hashPassword(alicePassword))
  insertMember.run('bob', 'bob', 'Bob Example', hashPassword(bobPassword))

  db.prepare('INSERT INTO topics (id, seq, author_id, title, body) VALUES (?, ?, ?, ?, ?)').run(
    'welcome',
    1,
    'alice',
    'Welcome board',
    'Share one local project update.',
  )
  db.prepare('INSERT INTO replies (id, seq, topic_id, author_id, body) VALUES (?, ?, ?, ?, ?)').run(
    'first-reply',
    1,
    'welcome',
    'bob',
    'My first update.',
  )
  db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('fixture_version', FIXTURE_VERSION)
  db.exec('COMMIT')
  db.exec('PRAGMA foreign_keys = ON; PRAGMA wal_checkpoint(TRUNCATE);')

  const counts = db
    .prepare(
      `SELECT (SELECT COUNT(*) FROM members) AS members, (SELECT COUNT(*) FROM topics) AS topics,
              (SELECT COUNT(*) FROM replies) AS replies, (SELECT COUNT(*) FROM follows) AS follows,
              (SELECT COUNT(*) FROM sessions) AS sessions`,
    )
    .get()
  db.close()
  console.log(
    `Reset OK (fixture ${FIXTURE_VERSION}) at ${dbPath}: members=${counts.members} topics=${counts.topics} replies=${counts.replies} follows=${counts.follows} sessions=${counts.sessions}`,
  )
} catch (error) {
  try {
    db?.exec('ROLLBACK')
  } catch {}
  fail(error instanceof Error ? error.message : String(error))
}
