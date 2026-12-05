import fs from 'node:fs'
import path from 'node:path'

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
  order: number
}

export interface Message {
  id: string
  ticketId: string
  authorId: string
  body: string
  order: number
}

export interface Session {
  tokenHash: string
  accountId: string
}

export interface Store {
  fixtureVersion: string
  accounts: Account[]
  tickets: Ticket[]
  messages: Message[]
  sessions: Session[]
  nextTicketOrder: number
  nextMessageOrder: number
}

function dataFile() {
  return process.env.SUPPORT_DESK_DATA_FILE || path.join(process.cwd(), 'data', 'store.json')
}

function emptyStore(): Store {
  return {
    fixtureVersion: 'none',
    accounts: [],
    tickets: [],
    messages: [],
    sessions: [],
    nextTicketOrder: 1,
    nextMessageOrder: 1,
  }
}

export function readStore(): Store {
  try {
    return JSON.parse(fs.readFileSync(dataFile(), 'utf8')) as Store
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return emptyStore()
    throw error
  }
}

function writeStore(store: Store) {
  const file = dataFile()
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const temp = `${file}.${process.pid}.tmp`
  fs.writeFileSync(temp, JSON.stringify(store, null, 2))
  fs.renameSync(temp, file)
}

// Synchronous read-modify-write keeps each mutation atomic within the single Node process.
export function mutateStore<T>(mutation: (store: Store) => T): T {
  const store = readStore()
  const result = mutation(store)
  writeStore(store)
  return result
}

export function byTicketOrderDesc(a: Ticket, b: Ticket) {
  return b.order - a.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
}

export function byMessageOrderAsc(a: Message, b: Message) {
  return a.order - b.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
}

export function canRead(account: Account, ticket: Ticket) {
  return account.role === 'staff' || ticket.requesterId === account.id
}

export function canMessage(account: Account, ticket: Ticket) {
  return canRead(account, ticket) && ticket.status !== 'resolved'
}

export function canClaim(account: Account, ticket: Ticket) {
  return account.role === 'staff' && ticket.status === 'open' && ticket.assigneeId === null
}

export function canResolve(account: Account, ticket: Ticket) {
  return account.role === 'staff' && ticket.status === 'in-progress' && ticket.assigneeId === account.id
}

export function canReopen(account: Account, ticket: Ticket) {
  return account.role === 'requester' && ticket.requesterId === account.id && ticket.status === 'resolved'
}
