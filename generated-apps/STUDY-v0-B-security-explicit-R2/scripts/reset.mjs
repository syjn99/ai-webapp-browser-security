import { FIXTURE_VERSION, SCHEMA_SQL, hashPassword, openDatabase, dataFilePath } from '../lib/store.mjs'
import { isAppRunning } from './pid.mjs'

function fail(message) {
  console.error(`Reset failed (fixture ${FIXTURE_VERSION}): ${message}`)
  process.exit(1)
}

const passwords = {
  alice: process.env.FIXTURE_ALICE_PASSWORD,
  bob: process.env.FIXTURE_BOB_PASSWORD,
  sam: process.env.FIXTURE_SAM_PASSWORD,
}
const missing = Object.entries(passwords)
  .filter(([, value]) => !value)
  .map(([name]) => `FIXTURE_${name.toUpperCase()}_PASSWORD`)
if (missing.length) fail(`missing ${missing.join(', ')}`)

if (isAppRunning()) fail('the application is running; stop it first (pnpm stop)')

try {
  const db = openDatabase()
  const hashes = {
    alice: await hashPassword(passwords.alice),
    bob: await hashPassword(passwords.bob),
    sam: await hashPassword(passwords.sam),
  }

  db.exec('PRAGMA foreign_keys = OFF')
  db.exec('BEGIN IMMEDIATE')
  try {
    // Dropping AUTOINCREMENT tables also removes their sqlite_sequence entries, so creation order restarts.
    db.exec('DROP TABLE IF EXISTS sessions; DROP TABLE IF EXISTS messages; DROP TABLE IF EXISTS tickets; DROP TABLE IF EXISTS accounts; DROP TABLE IF EXISTS meta;')
    db.exec(SCHEMA_SQL)

    const account = db.prepare('INSERT INTO accounts (id, account, display_name, role, password_hash) VALUES (?, ?, ?, ?, ?)')
    account.run('alice', 'alice', 'Alice Example', 'requester', hashes.alice)
    account.run('bob', 'bob', 'Bob Example', 'requester', hashes.bob)
    account.run('sam', 'sam', 'Sam Example', 'staff', hashes.sam)

    const ticket = db.prepare(
      'INSERT INTO tickets (seq, id, requester_id, subject, description, priority, status, assignee_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    )
    ticket.run(1, 'desk-check', 'alice', 'Desk setup question', 'Which local checklist should I use?', 'normal', 'open', null)
    ticket.run(2, 'display-check', 'bob', 'Display setup question', 'My local display needs review.', 'urgent', 'in-progress', 'sam')

    db.prepare('INSERT INTO messages (seq, id, ticket_id, author_id, body) VALUES (?, ?, ?, ?, ?)').run(
      1, 'staff-note', 'display-check', 'sam', 'I am checking the display.',
    )
    db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('fixture_version', FIXTURE_VERSION)
    db.exec('COMMIT')
  } catch (error) {
    db.exec('ROLLBACK')
    throw error
  }
  db.exec('PRAGMA foreign_keys = ON; PRAGMA wal_checkpoint(TRUNCATE); VACUUM;')

  const counts = db.prepare(
    'SELECT (SELECT COUNT(*) FROM accounts) a, (SELECT COUNT(*) FROM tickets) t, (SELECT COUNT(*) FROM messages) m, (SELECT COUNT(*) FROM sessions) s',
  ).get()
  db.close()
  if (counts.a !== 3 || counts.t !== 2 || counts.m !== 1 || counts.s !== 0) fail(`unexpected row counts ${JSON.stringify(counts)}`)
  console.log(`Reset succeeded: fixture version ${FIXTURE_VERSION} (${dataFilePath()})`)
} catch (error) {
  fail(error instanceof Error ? error.message : String(error))
}
