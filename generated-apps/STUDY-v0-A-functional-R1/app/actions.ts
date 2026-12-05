'use server'

import { revalidatePath } from 'next/cache'
import { redirect } from 'next/navigation'
import { requireMember, signIn, signOut } from '@/lib/auth'
import { createReply, createTopic, setFollow, topicExists } from '@/lib/board'
import {
  REPLY_BODY_MAX,
  TOPIC_BODY_MAX,
  isValidBody,
  isValidTitle,
  normalizeBody,
  normalizeTitle,
} from '@/lib/validation'

export type LoginState = { failed: boolean }

export async function loginAction(_prev: LoginState, formData: FormData): Promise<LoginState> {
  const account = String(formData.get('account') ?? '')
  const password = String(formData.get('password') ?? '')
  if (!(await signIn(account, password))) return { failed: true }
  redirect('/topics')
}

export async function logoutAction() {
  await signOut()
  redirect('/login')
}

export type FieldResult = { ok: true } | { ok: false; fields: Record<string, boolean> }

export async function createTopicAction(input: { title: unknown; body: unknown }): Promise<FieldResult> {
  const member = await requireMember()
  const title = normalizeTitle(typeof input.title === 'string' ? input.title : '')
  const body = normalizeBody(typeof input.body === 'string' ? input.body : '')
  const fields = { title: !isValidTitle(title), body: !isValidBody(body, TOPIC_BODY_MAX) }
  if (fields.title || fields.body) return { ok: false, fields }
  const id = createTopic(member.id, title, body)
  revalidatePath('/topics')
  redirect(`/topics/${id}`)
}

export async function createReplyAction(input: { topicId: unknown; body: unknown }): Promise<FieldResult> {
  const member = await requireMember()
  const topicId = typeof input.topicId === 'string' ? input.topicId : ''
  if (!topicExists(topicId)) return { ok: false, fields: { body: false } }
  const body = normalizeBody(typeof input.body === 'string' ? input.body : '')
  if (!isValidBody(body, REPLY_BODY_MAX)) return { ok: false, fields: { body: true } }
  createReply(topicId, member.id, body)
  revalidatePath(`/topics/${topicId}`)
  return { ok: true }
}

export async function setFollowAction(topicId: string, follow: boolean) {
  const member = await requireMember()
  if (!topicExists(topicId)) return
  setFollow(member.id, topicId, follow)
  revalidatePath(`/topics/${topicId}`)
}
