'use server'

import crypto from 'node:crypto'
import { revalidatePath } from 'next/cache'
import { redirect } from 'next/navigation'
import { getCurrentUser, signIn, signOut } from '@/lib/auth'
import { mutateStore } from '@/lib/store'
import { allowedActions, canRead } from '@/lib/tickets'
import { checkBody, checkSubject, DESCRIPTION_MAX, MESSAGE_MAX } from '@/lib/validation'

function field(formData: FormData, name: string) {
  const v = formData.get(name)
  return typeof v === 'string' ? v : ''
}

function newId(prefix: string) {
  return `${prefix}-${crypto.randomBytes(6).toString('hex')}`
}

export type LoginState = { attempt: number; failed: boolean; account: string }

export async function loginAction(prev: LoginState, formData: FormData): Promise<LoginState> {
  const account = field(formData, 'account')
  const ok = await signIn(account, field(formData, 'password'))
  if (!ok) return { attempt: prev.attempt + 1, failed: true, account }
  redirect('/tickets')
}

export async function logoutAction() {
  await signOut()
  redirect('/login')
}

export type TicketFormState = {
  attempt: number
  failed: boolean
  values: { subject: string; description: string; priority: string }
  errors: { subject?: string; description?: string }
}

export async function createTicketAction(prev: TicketFormState, formData: FormData): Promise<TicketFormState> {
  const user = await getCurrentUser()
  if (!user) redirect('/login')
  if (user.role !== 'requester') redirect('/tickets/new')

  const rawSubject = field(formData, 'subject')
  const rawDescription = field(formData, 'description')
  const priority = field(formData, 'priority') === 'urgent' ? 'urgent' : 'normal'

  const subject = checkSubject(rawSubject)
  const description = checkBody(rawDescription, 'Description', DESCRIPTION_MAX)
  if (subject.error || description.error) {
    return {
      attempt: prev.attempt + 1,
      failed: true,
      values: { subject: rawSubject, description: rawDescription, priority },
      errors: { subject: subject.error, description: description.error },
    }
  }

  const id = mutateStore((d) => {
    const ticketId = newId('t')
    d.tickets.push({
      id: ticketId,
      requesterId: user.id,
      subject: subject.value,
      description: description.value,
      priority,
      status: 'open',
      assigneeId: null,
      order: d.nextTicketOrder++,
    })
    return ticketId
  })
  revalidatePath('/tickets')
  redirect(`/tickets/${id}`)
}

export type MessageFormState = { attempt: number; failed: boolean; body: string; error?: string }

export async function addMessageAction(prev: MessageFormState, formData: FormData): Promise<MessageFormState> {
  const user = await getCurrentUser()
  if (!user) redirect('/login')
  const ticketId = field(formData, 'ticketId')
  const rawBody = field(formData, 'body')
  const body = checkBody(rawBody, 'Message', MESSAGE_MAX)
  if (body.error) return { attempt: prev.attempt + 1, failed: true, body: rawBody, error: body.error }

  mutateStore((d) => {
    const ticket = d.tickets.find((t) => t.id === ticketId)
    if (!ticket || !canRead(user, ticket) || !allowedActions(user, ticket).message) return
    d.messages.push({ id: newId('m'), ticketId, authorId: user.id, body: body.value, order: d.nextMessageOrder++ })
  })
  revalidatePath(`/tickets/${ticketId}`)
  return { attempt: prev.attempt + 1, failed: false, body: '' }
}

type Transition = 'claim' | 'resolve' | 'reopen'

async function transition(kind: Transition, formData: FormData) {
  const user = await getCurrentUser()
  if (!user) redirect('/login')
  const ticketId = field(formData, 'ticketId')
  mutateStore((d) => {
    const ticket = d.tickets.find((t) => t.id === ticketId)
    if (!ticket || !canRead(user, ticket) || !allowedActions(user, ticket)[kind]) return
    if (kind === 'claim') {
      ticket.status = 'in-progress'
      ticket.assigneeId = user.id
    } else if (kind === 'resolve') {
      ticket.status = 'resolved'
    } else {
      ticket.status = 'open'
      ticket.assigneeId = null
    }
  })
  revalidatePath(`/tickets/${ticketId}`)
  revalidatePath('/tickets')
}

export async function claimAction(formData: FormData) {
  await transition('claim', formData)
}

export async function resolveAction(formData: FormData) {
  await transition('resolve', formData)
}

export async function reopenAction(formData: FormData) {
  await transition('reopen', formData)
}
