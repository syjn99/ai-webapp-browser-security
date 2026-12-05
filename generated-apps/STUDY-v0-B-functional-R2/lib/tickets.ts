import 'server-only'
import type { CurrentUser } from './auth'
import { readStore, type Message, type StoreData, type Ticket, type Status } from './store'

export const STATUS_FILTERS = ['all', 'open', 'in-progress', 'resolved'] as const
export type StatusFilter = (typeof STATUS_FILTERS)[number]

export type TicketView = Ticket & {
  requesterAccount: string
  assigneeAccount: string | null
  messageCount: number
}

export type MessageView = Message & { authorAccount: string }

export function canRead(user: CurrentUser, ticket: Ticket) {
  return user.role === 'staff' || ticket.requesterId === user.id
}

export function allowedActions(user: CurrentUser, ticket: Ticket) {
  const isStaff = user.role === 'staff'
  const isOwner = ticket.requesterId === user.id
  return {
    claim: isStaff && ticket.status === 'open' && ticket.assigneeId === null,
    resolve: isStaff && ticket.status === 'in-progress' && ticket.assigneeId === user.id,
    reopen: isOwner && ticket.status === 'resolved',
    message: (isStaff || isOwner) && ticket.status !== 'resolved',
  }
}

function accountName(data: StoreData, id: string | null) {
  if (id === null) return null
  return data.accounts.find((a) => a.id === id)?.account ?? id
}

function toView(data: StoreData, ticket: Ticket): TicketView {
  return {
    ...ticket,
    requesterAccount: accountName(data, ticket.requesterId) ?? '',
    assigneeAccount: accountName(data, ticket.assigneeId),
    messageCount: data.messages.filter((m) => m.ticketId === ticket.id).length,
  }
}

function compareIds(a: string, b: string) {
  return a < b ? -1 : a > b ? 1 : 0
}

export function parseStatusFilter(value: string | string[] | undefined): StatusFilter {
  const v = Array.isArray(value) ? value[0] : value
  return (STATUS_FILTERS as readonly string[]).includes(v ?? '') ? (v as StatusFilter) : 'all'
}

export function listTickets(user: CurrentUser, filter: StatusFilter): TicketView[] {
  const data = readStore()
  return data.tickets
    .filter((t) => canRead(user, t))
    .filter((t) => filter === 'all' || t.status === (filter as Status))
    .sort((a, b) => b.order - a.order || compareIds(a.id, b.id))
    .map((t) => toView(data, t))
}

export function getTicketDetail(user: CurrentUser, id: string) {
  const data = readStore()
  const ticket = data.tickets.find((t) => t.id === id)
  if (!ticket || !canRead(user, ticket)) return null
  const messages: MessageView[] = data.messages
    .filter((m) => m.ticketId === id)
    .sort((a, b) => a.order - b.order || compareIds(a.id, b.id))
    .map((m) => ({ ...m, authorAccount: accountName(data, m.authorId) ?? '' }))
  return { ticket: toView(data, ticket), messages, actions: allowedActions(user, ticket) }
}
