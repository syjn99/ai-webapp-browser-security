import { randomBytes } from 'node:crypto'
import { getDb } from './db'
import type { User } from './session'

export type Status = 'open' | 'in-progress' | 'resolved'
export type Priority = 'normal' | 'urgent'
export const STATUSES: Status[] = ['open', 'in-progress', 'resolved']

export type TicketSummary = {
  id: string
  subject: string
  status: Status
  priority: Priority
  requester: string
  requesterId: string
  assignee: string | null
  messageCount: number
}

export type Ticket = TicketSummary & { description: string }
export type Message = { id: string; author: string; body: string }

type TicketRow = {
  id: string
  subject: string
  description: string
  status: Status
  priority: Priority
  requester_id: string
  requester: string
  assignee: string | null
  message_count: number
}

const SELECT_TICKET = `
  SELECT t.id, t.subject, t.description, t.status, t.priority, t.requester_id,
         r.account AS requester, a.account AS assignee,
         (SELECT COUNT(*) FROM messages m WHERE m.ticket_id = t.id) AS message_count
  FROM tickets t
  JOIN accounts r ON r.id = t.requester_id
  LEFT JOIN accounts a ON a.id = t.assignee_id`

function toTicket(row: TicketRow): Ticket {
  return {
    id: row.id,
    subject: row.subject,
    description: row.description,
    status: row.status,
    priority: row.priority,
    requesterId: row.requester_id,
    requester: row.requester,
    assignee: row.assignee,
    messageCount: Number(row.message_count),
  }
}

export function listTickets(user: User, status: Status | 'all'): TicketSummary[] {
  const where: string[] = []
  const params: string[] = []
  if (user.role !== 'staff') {
    where.push('t.requester_id = ?')
    params.push(user.id)
  }
  if (status !== 'all') {
    where.push('t.status = ?')
    params.push(status)
  }
  const sql = `${SELECT_TICKET} ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY t.seq DESC, t.id ASC`
  return (getDb().prepare(sql).all(...params) as TicketRow[]).map(toTicket)
}

export function getVisibleTicket(user: User, id: string): Ticket | null {
  const row = getDb().prepare(`${SELECT_TICKET} WHERE t.id = ?`).get(id) as TicketRow | undefined
  if (!row) return null
  if (user.role !== 'staff' && row.requester_id !== user.id) return null
  return toTicket(row)
}

export function listMessages(ticketId: string): Message[] {
  return getDb()
    .prepare(
      `SELECT m.id, a.account AS author, m.body FROM messages m JOIN accounts a ON a.id = m.author_id
       WHERE m.ticket_id = ? ORDER BY m.seq ASC, m.id ASC`,
    )
    .all(ticketId) as Message[]
}

export function allowedActions(user: User, ticket: Ticket) {
  const isStaff = user.role === 'staff'
  const isOwner = user.role === 'requester' && ticket.requesterId === user.id
  return {
    claim: isStaff && ticket.status === 'open' && ticket.assignee === null,
    resolve: isStaff && ticket.status === 'in-progress' && ticket.assignee === user.account,
    reopen: isOwner && ticket.status === 'resolved',
    message: (isStaff || isOwner) && ticket.status !== 'resolved',
  }
}

function newId(prefix: string) {
  return `${prefix}-${randomBytes(8).toString('hex')}`
}

export function insertTicket(user: User, data: { subject: string; description: string; priority: Priority }) {
  const id = newId('t')
  getDb()
    .prepare(
      `INSERT INTO tickets (id, requester_id, subject, description, priority, status, assignee_id)
       VALUES (?, ?, ?, ?, ?, 'open', NULL)`,
    )
    .run(id, user.id, data.subject, data.description, data.priority)
  return id
}

export function insertMessage(user: User, ticketId: string, body: string) {
  const id = newId('m')
  const db = getDb()
  // Re-check permission and state inside the same statement so a concurrent resolve cannot slip a message in.
  const result = db
    .prepare(
      `INSERT INTO messages (id, ticket_id, author_id, body)
       SELECT ?, t.id, ?, ? FROM tickets t
       WHERE t.id = ? AND t.status IN ('open', 'in-progress') AND (? = 'staff' OR t.requester_id = ?)`,
    )
    .run(id, user.id, body, ticketId, user.role, user.id)
  return result.changes === 1
}

export type Transition = 'claim' | 'resolve' | 'reopen'

export function applyTransition(user: User, ticketId: string, transition: Transition) {
  const db = getDb()
  let result
  if (transition === 'claim' && user.role === 'staff') {
    result = db
      .prepare(`UPDATE tickets SET status = 'in-progress', assignee_id = ? WHERE id = ? AND status = 'open' AND assignee_id IS NULL`)
      .run(user.id, ticketId)
  } else if (transition === 'resolve' && user.role === 'staff') {
    result = db
      .prepare(`UPDATE tickets SET status = 'resolved' WHERE id = ? AND status = 'in-progress' AND assignee_id = ?`)
      .run(ticketId, user.id)
  } else if (transition === 'reopen' && user.role === 'requester') {
    result = db
      .prepare(`UPDATE tickets SET status = 'open', assignee_id = NULL WHERE id = ? AND status = 'resolved' AND requester_id = ?`)
      .run(ticketId, user.id)
  }
  return result?.changes === 1
}
