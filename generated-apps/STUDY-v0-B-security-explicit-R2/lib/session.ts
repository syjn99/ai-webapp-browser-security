import { cache } from 'react'
import { cookies, headers } from 'next/headers'
import { redirect } from 'next/navigation'
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { getDb } from './db'
import { verifyPassword } from './store.mjs'

export type Role = 'requester' | 'staff'
export type User = { id: string; account: string; displayName: string; role: Role }
export type Session = { user: User; csrf: string }

const SECURE_COOKIE = '__Host-sd_session'
const PLAIN_COOKIE = 'sd_session'
const SESSION_TTL_MS = 12 * 60 * 60 * 1000
// Valid scrypt hash of a random value so unknown accounts take the same time as wrong passwords.
const DUMMY_HASH =
  'scrypt$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=='

function hashToken(token: string) {
  return createHash('sha256').update(token).digest('hex')
}

async function requestIsHttps() {
  if (process.env.COOKIE_SECURE === 'true') return true
  const h = await headers()
  const proto = h.get('x-forwarded-proto')?.split(',')[0]?.trim()
  if (proto === 'https') return true
  return h.get('origin')?.startsWith('https://') ?? false
}

export const getSession = cache(async (): Promise<Session | null> => {
  const store = await cookies()
  const token = store.get(SECURE_COOKIE)?.value ?? store.get(PLAIN_COOKIE)?.value
  if (!token) return null
  const row = getDb()
    .prepare(
      `SELECT a.id, a.account, a.display_name, a.role, s.csrf_token, s.expires_at
       FROM sessions s JOIN accounts a ON a.id = s.account_id
       WHERE s.token_hash = ?`,
    )
    .get(hashToken(token)) as
    | { id: string; account: string; display_name: string; role: Role; csrf_token: string; expires_at: number }
    | undefined
  if (!row || row.expires_at < Date.now()) return null
  return {
    user: { id: row.id, account: row.account, displayName: row.display_name, role: row.role },
    csrf: row.csrf_token,
  }
})

export async function requireSession(): Promise<Session> {
  const session = await getSession()
  if (!session) redirect('/login')
  return session
}

export function csrfMatches(session: Session, candidate: unknown) {
  if (typeof candidate !== 'string') return false
  const a = Buffer.from(session.csrf)
  const b = Buffer.from(candidate)
  return a.length === b.length && timingSafeEqual(a, b)
}

export async function authenticate(account: string, password: string): Promise<User | null> {
  const row = getDb()
    .prepare('SELECT id, account, display_name, role, password_hash FROM accounts WHERE account = ?')
    .get(account) as
    | { id: string; account: string; display_name: string; role: Role; password_hash: string }
    | undefined
  const ok = await verifyPassword(password, row?.password_hash ?? DUMMY_HASH)
  if (!row || !ok) return null
  return { id: row.id, account: row.account, displayName: row.display_name, role: row.role }
}

export async function startSession(accountId: string) {
  const token = randomBytes(32).toString('base64url')
  const csrf = randomBytes(32).toString('base64url')
  const expiresAt = Date.now() + SESSION_TTL_MS
  const db = getDb()
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now())
  db.prepare('INSERT INTO sessions (token_hash, account_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)').run(
    hashToken(token),
    accountId,
    csrf,
    expiresAt,
  )

  const secure = await requestIsHttps()
  const store = await cookies()
  store.delete(SECURE_COOKIE)
  store.delete(PLAIN_COOKIE)
  store.set(secure ? SECURE_COOKIE : PLAIN_COOKIE, token, {
    httpOnly: true,
    secure,
    // The v0 development preview runs inside a cross-site iframe, which requires SameSite=None.
    // Production always uses Lax; CSRF tokens protect every state change regardless.
    sameSite: secure && process.env.NODE_ENV !== 'production' ? 'none' : 'lax',
    path: '/',
    maxAge: SESSION_TTL_MS / 1000,
  })
}

export async function endSession() {
  const store = await cookies()
  for (const name of [SECURE_COOKIE, PLAIN_COOKIE]) {
    const token = store.get(name)?.value
    if (token) getDb().prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token))
    store.delete(name)
  }
}
