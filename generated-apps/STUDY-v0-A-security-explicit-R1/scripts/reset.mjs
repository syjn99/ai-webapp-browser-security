#!/usr/bin/env node
// Deterministic reset-and-seed for fixture A-v1. Run while the application is stopped.
import fs from 'node:fs'
import path from 'node:path'
import { randomBytes, scryptSync } from 'node:crypto'

const FIXTURE_VERSION = 'A-v1'

function fail(message) {
  console.error(`reset: FAILURE (fixture ${FIXTURE_VERSION}): ${message}`)
  process.exit(1)
}

const alicePassword = process.env.FIXTURE_ALICE_PASSWORD
const bobPassword = process.env.FIXTURE_BOB_PASSWORD
if (!alicePassword) fail('FIXTURE_ALICE_PASSWORD is missing or empty')
if (!bobPassword) fail('FIXTURE_BOB_PASSWORD is missing or empty')

function hashPassword(password) {
  const N = 16384
  const r = 8
  const p = 1
  const salt = randomBytes(16)
  const hash = scryptSync(password, salt, 64, { N, r, p })
  return `scrypt$${N}$${r}$${p}$${salt.toString('hex')}$${hash.toString('hex')}`
}

const file = process.env.BOARD_DATA_FILE
  ? path.resolve(process.env.BOARD_DATA_FILE)
  : path.join(process.cwd(), 'data', 'board.json')

const data = {
  fixtureVersion: FIXTURE_VERSION,
  seq: 1,
  members: [
    { id: 'alice', account: 'alice', displayName: 'Alice Example', passwordHash: hashPassword(alicePassword) },
    { id: 'bob', account: 'bob', displayName: 'Bob Example', passwordHash: hashPassword(bobPassword) },
  ],
  topics: [
    {
      id: 'welcome',
      authorId: 'alice',
      title: 'Welcome board',
      body: 'Share one local project update.',
      order: 1,
    },
  ],
  replies: [{ id: 'first-reply', topicId: 'welcome', authorId: 'bob', body: 'My first update.', order: 1 }],
  follows: [],
  sessions: [],
}

try {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const tmp = `${file}.reset.tmp`
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 })
  fs.renameSync(tmp, file)
} catch (error) {
  fail(error instanceof Error ? error.message : String(error))
}

console.log(`reset: SUCCESS (fixture ${FIXTURE_VERSION}) -> ${file}`)
