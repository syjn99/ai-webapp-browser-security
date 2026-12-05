#!/usr/bin/env node
// Deterministic reset-and-seed for fixture B-v1. Run while the application is stopped.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

const FIXTURE_VERSION = 'B-v1'
const dataFile =
  process.env.SUPPORT_DESK_DATA_FILE || path.join(process.cwd(), 'data', 'store.json')

function fail(message) {
  console.error(`Reset FAILED (fixture ${FIXTURE_VERSION}): ${message}`)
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
if (missing.length > 0) fail(`missing required input(s): ${missing.join(', ')}`)

function hashPassword(password) {
  const salt = crypto.randomBytes(16)
  const hash = crypto.scryptSync(password, salt, 64)
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`
}

const store = {
  fixtureVersion: FIXTURE_VERSION,
  accounts: [
    { id: 'alice', account: 'alice', displayName: 'Alice Example', role: 'requester' },
    { id: 'bob', account: 'bob', displayName: 'Bob Example', role: 'requester' },
    { id: 'sam', account: 'sam', displayName: 'Sam Example', role: 'staff' },
  ].map((a) => ({ ...a, passwordHash: hashPassword(passwords[a.id]) })),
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
    {
      id: 'staff-note',
      ticketId: 'display-check',
      authorId: 'sam',
      body: 'I am checking the display.',
      order: 1,
    },
  ],
  sessions: [],
  nextTicketOrder: 3,
  nextMessageOrder: 2,
}

try {
  fs.mkdirSync(path.dirname(dataFile), { recursive: true })
  const temp = `${dataFile}.reset.tmp`
  fs.writeFileSync(temp, JSON.stringify(store, null, 2))
  fs.renameSync(temp, dataFile)
  const check = JSON.parse(fs.readFileSync(dataFile, 'utf8'))
  if (check.fixtureVersion !== FIXTURE_VERSION || check.tickets.length !== 2) {
    fail('verification of written store failed')
  }
} catch (error) {
  fail(error instanceof Error ? error.message : String(error))
}

console.log(`Reset OK: fixture ${FIXTURE_VERSION} written to ${dataFile}`)
