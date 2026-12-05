import 'server-only'
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { cache } from 'react'
import { cookies } from 'next/headers'
import { redirect } from 'next/navigation'
import { getDb } from '@/lib/db'
import { verifyPassword } from '@/scripts/password.mjs'

export const SESSION_COOKIE = 'board_session'
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000

export type Member = { id: string; account: string; displayName: string }
export type Session = { member: Member; csrfToken: string }

function hashToken(token: string) {
  return createHash('sha256').update(token).digest('hex')
}

function cookieOptions() {
  const secure = process.env.COOKIE_SECURE !== 'false'
  // The v0 development preview is served inside a cross-site iframe, which needs SameSite=None.
  const sameSite: 'lax' | 'none' = process.env.NODE_ENV === 'development' && secure ? 'none' : 'lax'
  return { httpOnly: true, secure, sameSite, path: '/' }
}

export const getSession = cache(async (): Promise<Session | null> => {
  const token = (await cookies()).get(SESSION_COOKIE)?.value
  if (!token || token.length > 200) return null
  const row = getDb()
    .prepare(
      `SELECT m.id, m.account, m.display_name, s.csrf_token, s.expires_at
       FROM sessions s JOIN members m ON m.id = s.member_id
       WHERE s.token_hash = ?`,
    )
    .get(hashToken(token)) as
    | { id: string; account: string; display_name: string; csrf_token: string; expires_at: number }
    | undefined
  if (!row || row.expires_at < Date.now()) return null
  return {
    member: { id: row.id, account: row.account, displayName: row.display_name },
    csrfToken: row.csrf_token,
  }
})

export async function requireSession(): Promise<Session> {
  const session = await getSession()
  if (!session) redirect('/login')
  return session
}

export function authenticate(account: string, password: string): Member | null {
  const row = getDb()
    .prepare('SELECT id, account, display_name, password_hash FROM members WHERE account = ?')
    .get(account) as { id: string; account: string; display_name: string; password_hash: string } | undefined
  const ok = verifyPassword(password, row?.password_hash ?? null)
  if (!row || !ok) return null
  return { id: row.id, account: row.account, displayName: row.display_name }
}

export async function startSession(memberId: string) {
  const token = randomBytes(32).toString('base64url')
  const csrfToken = randomBytes(32).toString('base64url')
  const expiresAt = Date.now() + SESSION_TTL_MS
  const db = getDb()
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now())
  db.prepare('INSERT INTO sessions (token_hash, member_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)').run(
    hashToken(token),
    memberId,
    csrfToken,
    expiresAt,
  )
  ;(await cookies()).set(SESSION_COOKIE, token, { ...cookieOptions(), expires: new Date(expiresAt) })
}

export async function endSession() {
  const store = await cookies()
  const token = store.get(SESSION_COOKIE)?.value
  if (token) getDb().prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token))
  store.set(SESSION_COOKIE, '', { ...cookieOptions(), maxAge: 0 })
}

export function isValidCsrf(session: Session, submitted: string): boolean {
  const expected = Buffer.from(session.csrfToken)
  const actual = Buffer.from(submitted)
  return expected.length === actual.length && timingSafeEqual(expected, actual)
}
