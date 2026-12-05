import 'server-only'
import fs from 'node:fs'
import path from 'node:path'

export type Role = 'requester' | 'staff'
export type Priority = 'normal' | 'urgent'
export type Status = 'open' | 'in-progress' | 'resolved'

export type Account = {
  id: string
  account: string
  displayName: string
  role: Role
  passwordSalt: string
  passwordHash: string
}

export type Ticket = {
  id: string
  requesterId: string
  subject: string
  description: string
  priority: Priority
  status: Status
  assigneeId: string | null
  order: number
}

export type Message = {
  id: string
  ticketId: string
  authorId: string
  body: string
  order: number
}

export type Session = {
  tokenHash: string
  accountId: string
}

export type StoreData = {
  fixtureVersion: string
  nextTicketOrder: number
  nextMessageOrder: number
  accounts: Account[]
  tickets: Ticket[]
  messages: Message[]
  sessions: Session[]
}

export function dataFilePath() {
  return process.env.DESK_DATA_FILE
    ? path.resolve(process.env.DESK_DATA_FILE)
    : path.join(process.cwd(), 'data', 'store.json')
}

export class StoreMissingError extends Error {
  constructor(file: string) {
    super(`Data store not found at ${file}. Run "pnpm reset" with the fixture passwords first.`)
  }
}

export function readStore(): StoreData {
  const file = dataFilePath()
  if (!fs.existsSync(file)) throw new StoreMissingError(file)
  return JSON.parse(fs.readFileSync(file, 'utf8')) as StoreData
}

function writeStore(data: StoreData) {
  const file = dataFilePath()
  const tmp = `${file}.${process.pid}.tmp`
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2))
  fs.renameSync(tmp, file)
}

/**
 * Read-modify-write runs fully synchronously, so within the single Node
 * server process no other request can interleave between read and write.
 */
export function mutateStore<T>(fn: (data: StoreData) => T): T {
  const data = readStore()
  const result = fn(data)
  writeStore(data)
  return result
}
