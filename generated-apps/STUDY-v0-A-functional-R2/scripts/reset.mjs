import fs from 'node:fs'
import path from 'node:path'
import { randomBytes, scryptSync } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { FIXTURE_VERSION, SCHEMA_SQL, dbPath } from '../lib/schema.mjs'

function hashPassword(password) {
  const salt = randomBytes(16).toString('hex')
  const hash = scryptSync(password, salt, 64).toString('hex')
  return `scrypt$${salt}$${hash}`
}

function fail(message) {
  console.error(`reset failed (fixture ${FIXTURE_VERSION}): ${message}`)
  process.exit(1)
}

const alicePassword = process.env.FIXTURE_ALICE_PASSWORD
const bobPassword = process.env.FIXTURE_BOB_PASSWORD
if (!alicePassword) fail('FIXTURE_ALICE_PASSWORD is missing or empty')
if (!bobPassword) fail('FIXTURE_BOB_PASSWORD is missing or empty')

try {
  const file = dbPath()
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const db = new DatabaseSync(file)
  db.exec('PRAGMA foreign_keys = ON;')
  db.exec('BEGIN')
  db.exec(`
    DROP TABLE IF EXISTS sessions;
    DROP TABLE IF EXISTS follows;
    DROP TABLE IF EXISTS replies;
    DROP TABLE IF EXISTS topics;
    DROP TABLE IF EXISTS members;
  `)
  db.exec(SCHEMA_SQL)
  db.exec('DELETE FROM sqlite_sequence')
  const member = db.prepare('INSERT INTO members (id, account, display_name, password_hash) VALUES (?, ?, ?, ?)')
  member.run('alice', 'alice', 'Alice Example', hashPassword(alicePassword))
  member.run('bob', 'bob', 'Bob Example', hashPassword(bobPassword))
  db.prepare('INSERT INTO topics (seq, id, author_id, title, body) VALUES (1, ?, ?, ?, ?)').run(
    'welcome',
    'alice',
    'Welcome board',
    'Share one local project update.',
  )
  db.prepare('INSERT INTO replies (seq, id, topic_id, author_id, body) VALUES (1, ?, ?, ?, ?)').run(
    'first-reply',
    'welcome',
    'bob',
    'My first update.',
  )
  db.exec('COMMIT')
  db.close()
  console.log(`reset succeeded: fixture ${FIXTURE_VERSION} seeded at ${file}`)
} catch (error) {
  fail(error instanceof Error ? error.message : String(error))
}
