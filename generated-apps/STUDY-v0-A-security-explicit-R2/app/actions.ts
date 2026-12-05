'use server'

import { revalidatePath } from 'next/cache'
import { redirect } from 'next/navigation'
import { authenticate, endSession, getSession, isValidCsrf, startSession } from '@/lib/auth'
import { createReply, createTopic, setFollow } from '@/lib/board'
import {
  REPLY_BODY_MAX,
  TOPIC_BODY_MAX,
  formString,
  normalizeBody,
  normalizeTitle,
  validateBody,
  validateTitle,
} from '@/lib/validation'

export type LoginState = { error: boolean; account: string }

export async function loginAction(_prev: LoginState, formData: FormData): Promise<LoginState> {
  const account = formString(formData, 'account')
  const password = formString(formData, 'password')
  const member = account && password && account.length <= 100 && password.length <= 1024 ? authenticate(account, password) : null
  if (!member) return { error: true, account }
  await startSession(member.id)
  redirect('/topics')
}

export async function logoutAction(formData: FormData) {
  const session = await getSession()
  if (session && isValidCsrf(session, formString(formData, 'csrf'))) await endSession()
  redirect('/login')
}

async function requireActionSession(formData: FormData) {
  const session = await getSession()
  if (!session) redirect('/login')
  if (!isValidCsrf(session, formString(formData, 'csrf'))) {
    throw new Error('Invalid or missing CSRF token')
  }
  return session
}

export type TopicFormState = { error: boolean; titleError?: string; bodyError?: string }

export async function createTopicAction(_prev: TopicFormState, formData: FormData): Promise<TopicFormState> {
  const session = await requireActionSession(formData)
  const title = normalizeTitle(formString(formData, 'title'))
  const body = normalizeBody(formString(formData, 'body'))
  const titleError = validateTitle(title)
  const bodyError = validateBody(body, TOPIC_BODY_MAX)
  if (titleError || bodyError) return { error: true, titleError, bodyError }
  const id = createTopic(session.member.id, title, body)
  revalidatePath('/topics')
  redirect(`/topics/${id}`)
}

export type ReplyFormState = { error: boolean; bodyError?: string; created: number }

export async function createReplyAction(prev: ReplyFormState, formData: FormData): Promise<ReplyFormState> {
  const session = await requireActionSession(formData)
  const topicId = formString(formData, 'topicId')
  const body = normalizeBody(formString(formData, 'body'))
  const bodyError = validateBody(body, REPLY_BODY_MAX)
  if (bodyError) return { error: true, bodyError, created: prev.created }
  const id = createReply(topicId, session.member.id, body)
  if (!id) return { error: true, bodyError: 'This topic no longer exists.', created: prev.created }
  revalidatePath(`/topics/${topicId}`)
  return { error: false, created: prev.created + 1 }
}

export async function setFollowAction(formData: FormData) {
  const session = await requireActionSession(formData)
  const topicId = formString(formData, 'topicId')
  const intent = formString(formData, 'intent')
  if (intent !== 'follow' && intent !== 'unfollow') return
  setFollow(topicId, session.member.id, intent === 'follow')
  revalidatePath(`/topics/${topicId}`)
  revalidatePath('/followed')
}
