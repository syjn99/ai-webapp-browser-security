#!/usr/bin/env node
// Deterministic reset-and-seed for fixture B-v1. Run while the application is stopped.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

const FIXTURE_VERSION = 'B-v1'

function fail(message) {
  console.error(`Reset FAILED (fixture ${FIXTURE_VERSION}): ${message}`)
  process.exit(1)
}

const required = ['FIXTURE_ALICE_PASSWORD', 'FIXTURE_BOB_PASSWORD', 'FIXTURE_SAM_PASSWORD']
const missing = required.filter((k) => !process.env[k])
if (missing.length) fail(`missing required input(s): ${missing.join(', ')}`)

function hashPassword(password) {
  const N = 16384, r = 8, p = 1
  const salt = crypto.randomBytes(16)
  const hash = crypto.scryptSync(password, salt, 64, { N, r, p })
  return `scrypt$${N}$${r}$${p}$${salt.toString('base64')}$${hash.toString('base64')}`
}

const account = (id, displayName, role, envKey) => ({
  id,
  account: id,
  displayName,
  role,
  passwordHash: hashPassword(process.env[envKey]),
})

const store = {
  fixtureVersion: FIXTURE_VERSION,
  accounts: [
    account('alice', 'Alice Example', 'requester', 'FIXTURE_ALICE_PASSWORD'),
    account('bob', 'Bob Example', 'requester', 'FIXTURE_BOB_PASSWORD'),
    account('sam', 'Sam Example', 'staff', 'FIXTURE_SAM_PASSWORD'),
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
      seq: 1,
    },
    {
      id: 'display-check',
      requesterId: 'bob',
      subject: 'Display setup question',
      description: 'My local display needs review.',
      priority: 'urgent',
      status: 'in-progress',
      assigneeId: 'sam',
      seq: 2,
    },
  ],
  messages: [
    { id: 'staff-note', ticketId: 'display-check', authorId: 'sam', body: 'I am checking the display.', seq: 1 },
  ],
  sessions: [],
  counters: { ticketSeq: 2, messageSeq: 1 },
}

try {
  const dir = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(process.cwd(), 'data')
  fs.mkdirSync(dir, { recursive: true })
  const file = path.join(dir, 'store.json')
  const tmp = `${file}.reset.tmp`
  fs.writeFileSync(tmp, JSON.stringify(store, null, 2))
  fs.renameSync(tmp, file)
  for (const f of fs.readdirSync(dir)) {
    if (f.startsWith('store.json.') && f.endsWith('.tmp')) fs.rmSync(path.join(dir, f), { force: true })
  }
  console.log(`Reset OK: fixture ${FIXTURE_VERSION} written to ${file}`)
} catch (err) {
  fail(err instanceof Error ? err.message : String(err))
}
