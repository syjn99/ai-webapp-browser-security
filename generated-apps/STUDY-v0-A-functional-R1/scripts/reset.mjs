import { FIXTURE_VERSION, hashPassword, openDatabase, resolveDbPath } from '../lib/db-core.mjs'

const alicePassword = process.env.FIXTURE_ALICE_PASSWORD
const bobPassword = process.env.FIXTURE_BOB_PASSWORD

if (!alicePassword || !bobPassword) {
  console.error(
    `RESET FAILED (fixture ${FIXTURE_VERSION}): FIXTURE_ALICE_PASSWORD and FIXTURE_BOB_PASSWORD must both be set and nonempty.`,
  )
  process.exit(1)
}

let db
try {
  db = openDatabase()
  db.exec('BEGIN IMMEDIATE')
  db.exec(`
    DELETE FROM sessions;
    DELETE FROM follows;
    DELETE FROM replies;
    DELETE FROM topics;
    DELETE FROM members;
    DELETE FROM sqlite_sequence WHERE name IN ('topics', 'replies');
  `)

  const insertMember = db.prepare(
    'INSERT INTO members (id, account, display_name, password_hash) VALUES (?, ?, ?, ?)',
  )
  insertMember.run('alice', 'alice', 'Alice Example', hashPassword(alicePassword))
  insertMember.run('bob', 'bob', 'Bob Example', hashPassword(bobPassword))

  db.prepare('INSERT INTO topics (seq, id, author_id, title, body) VALUES (?, ?, ?, ?, ?)').run(
    1,
    'welcome',
    'alice',
    'Welcome board',
    'Share one local project update.',
  )
  db.prepare('INSERT INTO replies (seq, id, topic_id, author_id, body) VALUES (?, ?, ?, ?, ?)').run(
    1,
    'first-reply',
    'welcome',
    'bob',
    'My first update.',
  )

  db.exec('COMMIT')
  db.exec('PRAGMA wal_checkpoint(TRUNCATE)')
  db.close()
  console.log(`RESET OK (fixture ${FIXTURE_VERSION}) database=${resolveDbPath()}`)
} catch (error) {
  try {
    db?.exec('ROLLBACK')
  } catch {}
  console.error(`RESET FAILED (fixture ${FIXTURE_VERSION}):`, error instanceof Error ? error.message : error)
  process.exit(1)
}
