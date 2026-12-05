'use server'

import { revalidatePath } from 'next/cache'
import { redirect } from 'next/navigation'
import {
  csrfValid,
  endSession,
  findAccountByCredentials,
  getSession,
  startSession,
  type CurrentSession,
} from './auth'
import { allowedActions } from './tickets'
import { mutateStore, newId, type Priority } from './store'
import { formString, validateBody, validateSubject } from './validation'

export interface FormResult {
  message: string
  fields?: Record<string, string>
  ok?: boolean
}

export async function loginAction(fd: FormData): Promise<FormResult> {
  const acc = findAccountByCredentials(formString(fd, 'account'), formString(fd, 'password'))
  if (!acc) return { message: 'Invalid sign-in' }
  await startSession(acc.id)
  redirect('/tickets')
}

export async function logoutAction(fd: FormData): Promise<void> {
  const session = await getSession()
  if (session && csrfValid(session, fd.get('csrf'))) await endSession()
  redirect('/login')
}

async function authorized(fd: FormData): Promise<CurrentSession> {
  const session = await getSession()
  if (!session) redirect('/login')
  if (!csrfValid(session, fd.get('csrf'))) throw new Error('Invalid request token')
  return session
}

export async function createTicketAction(fd: FormData): Promise<FormResult> {
  const { user } = await authorized(fd)
  if (user.role !== 'requester') return { message: 'Action unavailable' }

  const subject = validateSubject(formString(fd, 'subject'))
  const description = validateBody(formString(fd, 'description'), 2000, 'Description')
  const priorityRaw = formString(fd, 'priority')
  const fields: Record<string, string> = {}
  if (!subject.ok) fields.subject = subject.error
  if (!description.ok) fields.description = description.error
  if (priorityRaw !== 'normal' && priorityRaw !== 'urgent') fields.priority = 'Choose Normal or Urgent.'
  if (!subject.ok || !description.ok || fields.priority) return { message: 'Check fields', fields }

  const id = mutateStore((s) => {
    const ticketId = newId('tk', s.tickets)
    s.counters.ticketSeq += 1
    s.tickets.push({
      id: ticketId,
      requesterId: user.id,
      subject: subject.value,
      description: description.value,
      priority: priorityRaw as Priority,
      status: 'open',
      assigneeId: null,
      seq: s.counters.ticketSeq,
    })
    return ticketId
  })
  revalidatePath('/tickets', 'layout')
  redirect(`/tickets/${encodeURIComponent(id)}`)
}

export async function addMessageAction(fd: FormData): Promise<FormResult> {
  const { user } = await authorized(fd)
  const ticketId = formString(fd, 'ticketId')
  const body = validateBody(formString(fd, 'body'), 1000, 'Message')
  if (!body.ok) return { message: 'Check fields', fields: { body: body.error } }

  const added = mutateStore((s) => {
    const t = s.tickets.find((x) => x.id === ticketId)
    if (!t || !allowedActions(user, t).message) return false
    s.counters.messageSeq += 1
    s.messages.push({
      id: newId('msg', s.messages),
      ticketId: t.id,
      authorId: user.id,
      body: body.value,
      seq: s.counters.messageSeq,
    })
    return true
  })
  revalidatePath('/tickets', 'layout')
  return added ? { message: '', ok: true } : { message: 'Action unavailable' }
}

type Transition = 'claim' | 'resolve' | 'reopen'

async function transition(fd: FormData, action: Transition): Promise<void> {
  const { user } = await authorized(fd)
  const ticketId = formString(fd, 'ticketId')
  mutateStore((s) => {
    const t = s.tickets.find((x) => x.id === ticketId)
    if (!t || !allowedActions(user, t)[action]) return
    if (action === 'claim') {
      t.status = 'in-progress'
      t.assigneeId = user.id
    } else if (action === 'resolve') {
      t.status = 'resolved'
    } else {
      t.status = 'open'
      t.assigneeId = null
    }
  })
  revalidatePath('/tickets', 'layout')
}

export async function claimAction(fd: FormData) {
  await transition(fd, 'claim')
}
export async function resolveAction(fd: FormData) {
  await transition(fd, 'resolve')
}
export async function reopenAction(fd: FormData) {
  await transition(fd, 'reopen')
}
