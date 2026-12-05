import { cookies } from 'next/headers'
import { redirect } from 'next/navigation'
import { memberForSession, type Member } from './db'

export const SESSION_COOKIE = 'a_session'

export async function currentMember(): Promise<Member | null> {
  const store = await cookies()
  return memberForSession(store.get(SESSION_COOKIE)?.value)
}

export async function requireMember(): Promise<Member> {
  const member = await currentMember()
  if (!member) redirect('/login')
  return member
}
