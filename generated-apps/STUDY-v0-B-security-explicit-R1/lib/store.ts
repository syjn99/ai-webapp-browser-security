import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'

export type Role = 'requester' | 'staff'
export type Priority = 'normal' | 'urgent'
export type Status = 'open' | 'in-progress' | 'resolved'

export interface Account {
  id: string
  account: string
  displayName: string
  role: Role
  passwordHash: string
}

export interface Ticket {
  id: string
  requesterId: string
  subject: string
  description: string
  priority: Priority
  status: Status
  assigneeId: string | null
  seq: number
}

export interface Message {
  id: string
  ticketId: string
  authorId: string
  body: string
  seq: number
}

export interface Session {
  tokenHash: string
  accountId: string
  csrfToken: string
  expiresAt: number
}

export interface Store {
  fixtureVersion: string
  accounts: Account[]
  tickets: Ticket[]
  messages: Message[]
  sessions: Session[]
  counters: { ticketSeq: number; messageSeq: number }
}

function storeFile(): string {
  const dir = process.env.DATA_DIR
    ? path.resolve(process.env.DATA_DIR)
    : path.join(process.cwd(), 'data')
  return path.join(dir, 'store.json')
}

export function readStore(): Store {
  const file = storeFile()
  if (!fs.existsSync(file)) {
    throw new Error(
      `Data store not initialized at ${file}. Run the reset command (pnpm reset) first.`,
    )
  }
  return JSON.parse(fs.readFileSync(file, 'utf8')) as Store
}

function writeStore(store: Store): void {
  const file = storeFile()
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`
  const fd = fs.openSync(tmp, 'w')
  try {
    fs.writeFileSync(fd, JSON.stringify(store, null, 2))
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  fs.renameSync(tmp, file)
}

// Synchronous read-modify-write: Node runs it to completion without interleaving,
// so each mutation is atomic within the single server process.
export function mutateStore<T>(fn: (store: Store) => T): T {
  const store = readStore()
  const result = fn(store)
  writeStore(store)
  return result
}

export function newId(prefix: string, taken: { id: string }[]): string {
  for (;;) {
    const id = `${prefix}-${crypto.randomBytes(6).toString('hex')}`
    if (!taken.some((x) => x.id === id)) return id
  }
}
