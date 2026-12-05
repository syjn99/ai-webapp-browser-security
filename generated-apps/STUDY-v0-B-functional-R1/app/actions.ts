'use server'

import crypto from 'node:crypto'
import { cookies } from 'next/headers'
import { redirect } from 'next/navigation'
import { revalidatePath } from 'next/cache'
import {
  SESSION_COOKIE,
  cookieOptions,
  getCurrentAccount,
  hashToken,
  requireAccount,
  verifyPassword,
} from '@/lib/session'
import {
  canClaim,
  canMessage,
  canReopen,
  canResolve,
  mutateStore,
  readStore,
  type Account,
  type Priority,
  type Ticket,
} from '@/lib/store'
import {
  DESCRIPTION_MAX,
  MESSAGE_MAX,
  bodyError,
  normalizeBody,
  normalizeSubject,
  subjectError,
} from '@/lib/validation'

export type LoginState = { failed: boolean }

export async function login(_prev: LoginState, formData: FormData): Promise<LoginState> {
  const accountName = String(formData.get('account') ?? '')
  const password = String(formData.get('password') ?? '')
  const account = readStore().accounts.find((a) => a.account === accountName)
  if (!account || !password || !verifyPassword(password, account.passwordHash)) {
    return { failed: true }
  }
  const token = crypto.randomBytes(32).toString('hex')
  mutateStore((store) => {
    store.sessions.push({ tokenHash: hashToken(token), accountId: account.id })
  })
  ;(await cookies()).set(SESSION_COOKIE, token, await cookieOptions())
  redirect('/tickets')
}

export async function logout() {
  const jar = await cookies()
  const token = jar.get(SESSION_COOKIE)?.value
  if (token) {
    const tokenHash = hashToken(token)
    mutateStore((store) => {
      store.sessions = store.sessions.filter((s) => s.tokenHash !== tokenHash)
    })
  }
  jar.set(SESSION_COOKIE, '', { ...(await cookieOptions()), maxAge: 0 })
  redirect('/login')
}

export type FieldErrors = Partial<Record<'subject' | 'description' | 'body', string>>
export type FormResult = { ok: true } | { ok: false; errors: FieldErrors }

export async function createTicket(input: {
  subject: string
  description: string
  priority: string
}): Promise<FormResult> {
  const account = await getCurrentAccount()
  if (!account) redirect('/login')
  if (account.role !== 'requester') return { ok: false, errors: {} }

  const errors: FieldErrors = {}
  const subjectProblem = subjectError(String(input.subject ?? ''))
  if (subjectProblem) errors.subject = subjectProblem
  const descriptionProblem = bodyError(String(input.description ?? ''), 'Description', DESCRIPTION_MAX)
  if (descriptionProblem) errors.description = descriptionProblem
  const priority: Priority | null =
    input.priority === 'normal' || input.priority === 'urgent' ? input.priority : null
  if (Object.keys(errors).length > 0 || !priority) return { ok: false, errors }

  const id = crypto.randomUUID()
  mutateStore((store) => {
    store.tickets.push({
      id,
      requesterId: account.id,
      subject: normalizeSubject(input.subject),
      description: normalizeBody(input.description),
      priority,
      status: 'open',
      assigneeId: null,
      order: store.nextTicketOrder++,
    })
  })
  revalidatePath('/', 'layout')
  redirect(`/tickets/${id}`)
}

export async function addMessage(ticketId: string, body: string): Promise<FormResult> {
  const account = await getCurrentAccount()
  if (!account) redirect('/login')
  const problem = bodyError(String(body ?? ''), 'Message', MESSAGE_MAX)
  if (problem) return { ok: false, errors: { body: problem } }

  const added = mutateStore((store) => {
    const ticket = store.tickets.find((t) => t.id === ticketId)
    if (!ticket || !canMessage(account, ticket)) return false
    store.messages.push({
      id: crypto.randomUUID(),
      ticketId,
      authorId: account.id,
      body: normalizeBody(body),
      order: store.nextMessageOrder++,
    })
    return true
  })
  revalidatePath('/', 'layout')
  return added ? { ok: true } : { ok: false, errors: {} }
}

async function transition(
  ticketId: string,
  allowed: (account: Account, ticket: Ticket) => boolean,
  apply: (ticket: Ticket, account: Account) => void,
) {
  const account = await requireAccount()
  mutateStore((store) => {
    const ticket = store.tickets.find((t) => t.id === ticketId)
    if (ticket && allowed(account, ticket)) apply(ticket, account)
  })
  revalidatePath('/', 'layout')
}

export async function claimTicket(ticketId: string) {
  await transition(ticketId, canClaim, (ticket, account) => {
    ticket.status = 'in-progress'
    ticket.assigneeId = account.id
  })
}

export async function resolveTicket(ticketId: string) {
  await transition(ticketId, canResolve, (ticket) => {
    ticket.status = 'resolved'
  })
}

export async function reopenTicket(ticketId: string) {
  await transition(ticketId, canReopen, (ticket) => {
    ticket.status = 'open'
    ticket.assigneeId = null
  })
}
