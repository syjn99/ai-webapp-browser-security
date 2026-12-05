'use server'

import { redirect } from 'next/navigation'
import { revalidatePath } from 'next/cache'
import { authenticate, endSession, getCurrent, requireCurrentWithCsrf, startSession } from '@/lib/auth'
import { insertReply, insertTopic, setFollowState } from '@/lib/store'
import {
  REPLY_BODY_MAX,
  TOPIC_BODY_MAX,
  formString,
  isValidBody,
  isValidTitle,
  normalizeBody,
  normalizeTitle,
} from '@/lib/validation'

export type LoginState = { failed: boolean }

export async function login(_prev: LoginState, formData: FormData): Promise<LoginState> {
  const account = formString(formData, 'account')
  const password = formString(formData, 'password')
  const member =
    account.length <= 100 && password.length <= 1024 && password.length > 0
      ? authenticate(account, password)
      : null
  if (!member) return { failed: true }
  await startSession(member.id)
  redirect('/topics')
}

export async function logout(formData: FormData) {
  const current = await getCurrent()
  if (current) {
    await requireCurrentWithCsrf(formData)
    await endSession()
  }
  redirect('/login')
}

export type TopicFormState = {
  invalid: boolean
  title: string
  body: string
  titleError: boolean
  bodyError: boolean
  key: number
}

export async function createTopic(prev: TopicFormState, formData: FormData): Promise<TopicFormState> {
  const current = await requireCurrentWithCsrf(formData)
  const rawTitle = formString(formData, 'title')
  const body = normalizeBody(formString(formData, 'body'))
  const title = normalizeTitle(rawTitle)
  const titleError = !isValidTitle(title)
  const bodyError = !isValidBody(body, TOPIC_BODY_MAX)
  if (titleError || bodyError) {
    return {
      invalid: true,
      title: rawTitle.replace(/[\r\n]/g, ''),
      body,
      titleError,
      bodyError,
      key: prev.key + 1,
    }
  }
  const id = insertTopic(current.member.id, title, body)
  revalidatePath('/topics')
  redirect(`/topics/${encodeURIComponent(id)}`)
}

export type ReplyFormState = { invalid: boolean; body: string; key: number }

export async function createReply(prev: ReplyFormState, formData: FormData): Promise<ReplyFormState> {
  const current = await requireCurrentWithCsrf(formData)
  const topicId = formString(formData, 'topicId')
  const body = normalizeBody(formString(formData, 'body'))
  if (!isValidBody(body, REPLY_BODY_MAX)) {
    return { invalid: true, body, key: prev.key + 1 }
  }
  if (!insertReply(topicId, current.member.id, body)) {
    return { invalid: true, body, key: prev.key + 1 }
  }
  revalidatePath(`/topics/${encodeURIComponent(topicId)}`)
  return { invalid: false, body: '', key: prev.key + 1 }
}

export async function updateFollow(formData: FormData) {
  const current = await requireCurrentWithCsrf(formData)
  const topicId = formString(formData, 'topicId')
  const follow = formString(formData, 'follow') === 'yes'
  setFollowState(current.member.id, topicId, follow)
  revalidatePath(`/topics/${encodeURIComponent(topicId)}`)
}
