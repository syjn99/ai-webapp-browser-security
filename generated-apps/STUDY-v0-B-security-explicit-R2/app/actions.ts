'use server'

import { revalidatePath } from 'next/cache'
import { redirect } from 'next/navigation'
import { authenticate, csrfMatches, endSession, getSession, startSession } from '@/lib/session'
import { applyTransition, insertMessage, insertTicket, type Transition } from '@/lib/tickets'
import { validateMessage, validateTicket, type FieldErrors } from '@/lib/validation'

export type LoginState = { failed: boolean }

export async function login(_prev: LoginState, formData: FormData): Promise<LoginState> {
  const account = formData.get('account')
  const password = formData.get('password')
  if (typeof account !== 'string' || typeof password !== 'string' || !account || !password) return { failed: true }
  const user = await authenticate(account, password)
  if (!user) return { failed: true }
  await startSession(user.id)
  redirect('/tickets')
}

export async function logout(formData: FormData) {
  const session = await getSession()
  if (session && !csrfMatches(session, formData.get('csrf'))) return
  await endSession()
  redirect('/login')
}

export type FormResult = { invalid: boolean; errors: FieldErrors; notice?: string }

export async function createTicket(input: {
  subject: unknown
  description: unknown
  priority: unknown
  csrf: unknown
}): Promise<FormResult> {
  const session = await getSession()
  if (!session) redirect('/login')
  if (!csrfMatches(session, input.csrf)) return { invalid: false, errors: {}, notice: 'Your session expired. Reload the page.' }
  if (session.user.role !== 'requester') return { invalid: false, errors: {}, notice: 'Action unavailable' }

  const result = validateTicket(input)
  if (!result.ok) return { invalid: true, errors: result.errors }

  const id = insertTicket(session.user, result.value)
  revalidatePath('/tickets')
  redirect(`/tickets/${encodeURIComponent(id)}`)
}

export async function addMessage(input: { ticketId: unknown; body: unknown; csrf: unknown }): Promise<FormResult & { ok?: boolean }> {
  const session = await getSession()
  if (!session) redirect('/login')
  if (!csrfMatches(session, input.csrf)) return { invalid: false, errors: {}, notice: 'Your session expired. Reload the page.' }
  if (typeof input.ticketId !== 'string') return { invalid: false, errors: {}, notice: 'Ticket unavailable' }

  const result = validateMessage(input.body)
  if (!result.ok) return { invalid: true, errors: result.errors }

  const added = insertMessage(session.user, input.ticketId, result.value)
  revalidatePath(`/tickets/${input.ticketId}`)
  if (!added) return { invalid: false, errors: {}, notice: 'Messages are not allowed on this ticket right now.' }
  return { ok: true, invalid: false, errors: {} }
}

const TRANSITIONS: Transition[] = ['claim', 'resolve', 'reopen']

export async function transitionTicket(formData: FormData) {
  const session = await getSession()
  if (!session) redirect('/login')
  if (!csrfMatches(session, formData.get('csrf'))) return
  const ticketId = formData.get('ticketId')
  const transition = formData.get('transition')
  if (typeof ticketId !== 'string' || !TRANSITIONS.includes(transition as Transition)) return
  applyTransition(session.user, ticketId, transition as Transition)
  revalidatePath(`/tickets/${ticketId}`)
  revalidatePath('/tickets')
}
