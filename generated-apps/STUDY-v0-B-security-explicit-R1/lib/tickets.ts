import { readStore, type Account, type Message, type Status, type Store, type Ticket } from './store'
import type { CurrentSession } from './auth'

export const STATUS_FILTERS = ['all', 'open', 'in-progress', 'resolved'] as const
export type StatusFilter = (typeof STATUS_FILTERS)[number]

export function parseStatusFilter(v: unknown): StatusFilter {
  return typeof v === 'string' && (STATUS_FILTERS as readonly string[]).includes(v)
    ? (v as StatusFilter)
    : 'all'
}

type User = CurrentSession['user']

export function canRead(user: User, ticket: Ticket): boolean {
  return user.role === 'staff' || ticket.requesterId === user.id
}

export function allowedActions(user: User, t: Ticket) {
  const isStaff = user.role === 'staff'
  const isOwner = t.requesterId === user.id
  return {
    claim: isStaff && t.status === 'open' && t.assigneeId === null,
    resolve: isStaff && t.status === 'in-progress' && t.assigneeId === user.id,
    reopen: isOwner && t.status === 'resolved',
    message: (isStaff || isOwner) && t.status !== 'resolved',
  }
}

const byCreation = (a: { seq: number; id: string }, b: { seq: number; id: string }) =>
  a.seq - b.seq || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)

function accountName(store: Store, id: string | null): string {
  if (!id) return 'unassigned'
  return store.accounts.find((a: Account) => a.id === id)?.account ?? 'unknown'
}

export interface TicketView extends Ticket {
  requester: string
  assignee: string
  messageCount: number
}

function toView(store: Store, t: Ticket): TicketView {
  return {
    ...t,
    requester: accountName(store, t.requesterId),
    assignee: accountName(store, t.assigneeId),
    messageCount: store.messages.filter((m) => m.ticketId === t.id).length,
  }
}

export function listTickets(user: User, filter: StatusFilter): TicketView[] {
  const store = readStore()
  return store.tickets
    .filter((t) => canRead(user, t))
    .filter((t) => filter === 'all' || t.status === (filter as Status))
    .sort((a, b) => -byCreation(a, b))
    .map((t) => toView(store, t))
}

export interface MessageView extends Message {
  author: string
}

export function getTicketForUser(
  user: User,
  id: string,
): { ticket: TicketView; messages: MessageView[] } | null {
  const store = readStore()
  const t = store.tickets.find((x) => x.id === id)
  if (!t || !canRead(user, t)) return null
  const messages = store.messages
    .filter((m) => m.ticketId === t.id)
    .sort(byCreation)
    .map((m) => ({ ...m, author: accountName(store, m.authorId) }))
  return { ticket: toView(store, t), messages }
}
