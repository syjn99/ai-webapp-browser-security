#!/usr/bin/env node
// Deterministic reset-and-seed for the support desk data store (fixture B-v1).
// Run while the application is stopped. Replaces the whole store file, so all
// non-seed records and all sessions are removed.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

const FIXTURE_VERSION = 'B-v1'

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
  .filter(([, v]) => typeof v !== 'string' || v.length === 0)
  .map(([k]) => `FIXTURE_${k.toUpperCase()}_PASSWORD`)
if (missing.length > 0) fail(`missing ${missing.join(', ')}`)

function account(id, displayName, role) {
  const passwordSalt = crypto.randomBytes(16).toString('hex')
  const passwordHash = crypto.scryptSync(passwords[id], passwordSalt, 32).toString('hex')
  return { id, account: id, displayName, role, passwordSalt, passwordHash }
}

const store = {
  fixtureVersion: FIXTURE_VERSION,
  nextTicketOrder: 3,
  nextMessageOrder: 2,
  accounts: [
    account('alice', 'Alice Example', 'requester'),
    account('bob', 'Bob Example', 'requester'),
    account('sam', 'Sam Example', 'staff'),
  ],
  tickets: [
    {
      id: 'desk-check',
      requesterId: 'alice',
      subject: 'Desk setup question',
      description: 'Which local checklist should I use?',
      priority: 'normal',
      status: 'open',
      assigneeId: null,
      order: 1,
    },
    {
      id: 'display-check',
      requesterId: 'bob',
      subject: 'Display setup question',
      description: 'My local display needs review.',
      priority: 'urgent',
      status: 'in-progress',
      assigneeId: 'sam',
      order: 2,
    },
  ],
  messages: [
    { id: 'staff-note', ticketId: 'display-check', authorId: 'sam', body: 'I am checking the display.', order: 1 },
  ],
  sessions: [],
}

try {
  const file = process.env.DESK_DATA_FILE
    ? path.resolve(process.env.DESK_DATA_FILE)
    : path.join(process.cwd(), 'data', 'store.json')
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const tmp = `${file}.reset.tmp`
  fs.writeFileSync(tmp, JSON.stringify(store, null, 2))
  fs.renameSync(tmp, file)
  console.log(`Reset succeeded: fixture ${FIXTURE_VERSION} written to ${file}`)
} catch (error) {
  fail(error instanceof Error ? error.message : String(error))
}
