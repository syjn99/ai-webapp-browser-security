'use server'

import { cookies, headers } from 'next/headers'
import { redirect } from 'next/navigation'
import { revalidatePath } from 'next/cache'
import { authenticate, createReply, createTopic, deleteSession, getTopic, setFollow } from '@/lib/db'
import { SESSION_COOKIE, requireMember } from '@/lib/session'
import { REPLY_BODY_MAX, TOPIC_BODY_MAX, validateBody, validateTitle, normalizeNewlines } from '@/lib/validation'

export type LoginState = { error: boolean; account: string; attempt: number }

export async function loginAction(prev: LoginState, formData: FormData): Promise<LoginState> {
  const account = String(formData.get('account') ?? '')
  const password = String(formData.get('password') ?? '')
  const token = authenticate(account, password)
  if (!token) return { error: true, account, attempt: prev.attempt + 1 }
  const proto = (await headers()).get('x-forwarded-proto')
  const secure = proto === 'https'
  ;(await cookies()).set(SESSION_COOKIE, token, {
    httpOnly: true,
    path: '/',
    secure,
    sameSite: secure ? 'none' : 'lax',
  })
  redirect('/topics')
}

export async function logoutAction() {
  const store = await cookies()
  const token = store.get(SESSION_COOKIE)?.value
  if (token) deleteSession(token)
  store.delete(SESSION_COOKIE)
  redirect('/login')
}

export type TopicFormState = {
  attempt: number
  invalid: boolean
  values: { title: string; body: string }
  errors: { title?: string; body?: string }
}

export async function createTopicAction(prev: TopicFormState, formData: FormData): Promise<TopicFormState> {
  const member = await requireMember()
  const rawTitle = String(formData.get('title') ?? '')
  const rawBody = String(formData.get('body') ?? '')
  const title = validateTitle(rawTitle)
  const body = validateBody(rawBody, TOPIC_BODY_MAX)
  if (title.error || body.error) {
    return {
      attempt: prev.attempt + 1,
      invalid: true,
      values: { title: rawTitle, body: normalizeNewlines(rawBody) },
      errors: { title: title.error, body: body.error },
    }
  }
  const id = createTopic(member.id, title.value, body.value)
  revalidatePath('/topics')
  redirect(`/topics/${encodeURIComponent(id)}`)
}

export type ReplyFormState = { attempt: number; invalid: boolean; body: string; error?: string }

export async function createReplyAction(prev: ReplyFormState, formData: FormData): Promise<ReplyFormState> {
  const member = await requireMember()
  const topicId = String(formData.get('topicId') ?? '')
  const rawBody = String(formData.get('body') ?? '')
  const body = validateBody(rawBody, REPLY_BODY_MAX)
  if (body.error || !getTopic(topicId)) {
    return { attempt: prev.attempt + 1, invalid: true, body: normalizeNewlines(rawBody), error: body.error }
  }
  createReply(topicId, member.id, body.value)
  revalidatePath(`/topics/${topicId}`)
  return { attempt: prev.attempt + 1, invalid: false, body: '' }
}

export async function followAction(formData: FormData) {
  const member = await requireMember()
  const topicId = String(formData.get('topicId') ?? '')
  const follow = formData.get('intent') === 'follow'
  setFollow(topicId, member.id, follow)
  revalidatePath(`/topics/${topicId}`)
  revalidatePath('/followed')
}
