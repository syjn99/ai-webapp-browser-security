import crypto from 'node:crypto'
import { cache } from 'react'
import { cookies, headers } from 'next/headers'
import { redirect } from 'next/navigation'
import { mutateStore, readStore, type Account } from './store'

const COOKIE_NAME = 'b_session'
const SESSION_TTL_MS = 12 * 60 * 60 * 1000
const DUMMY_HASH = `scrypt$16384$8$1$${Buffer.alloc(16).toString('base64')}$${Buffer.alloc(64).toString('base64')}`

const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest('hex')

export function verifyPassword(stored: string, password: string): boolean {
  const [scheme, n, r, p, saltB64, hashB64] = stored.split('$')
  if (scheme !== 'scrypt') return false
  const expected = Buffer.from(hashB64, 'base64')
  const actual = crypto.scryptSync(password, Buffer.from(saltB64, 'base64'), expected.length, {
    N: Number(n),
    r: Number(r),
    p: Number(p),
  })
  return crypto.timingSafeEqual(actual, expected)
}

export function findAccountByCredentials(account: string, password: string): Account | null {
  const acc = readStore().accounts.find((a) => a.account === account)
  // Always run scrypt so response timing does not reveal which accounts exist.
  const ok = verifyPassword(acc?.passwordHash ?? DUMMY_HASH, password)
  return acc && ok ? acc : null
}

async function cookieOptions() {
  const dev = process.env.NODE_ENV !== 'production'
  const proto = (await headers()).get('x-forwarded-proto')
  const override = process.env.COOKIE_SECURE
  const secure =
    dev || override === 'true' ? true : override === 'false' ? false : proto === 'https'
  return {
    httpOnly: true,
    // Development previews render inside a cross-site iframe, which requires SameSite=None.
    sameSite: dev ? ('none' as const) : ('lax' as const),
    secure,
    path: '/',
    maxAge: SESSION_TTL_MS / 1000,
  }
}

export async function startSession(accountId: string): Promise<void> {
  const token = crypto.randomBytes(32).toString('base64url')
  const now = Date.now()
  mutateStore((s) => {
    s.sessions = s.sessions.filter((x) => x.expiresAt > now)
    s.sessions.push({
      tokenHash: sha256(token),
      accountId,
      csrfToken: crypto.randomBytes(32).toString('base64url'),
      expiresAt: now + SESSION_TTL_MS,
    })
  })
  ;(await cookies()).set(COOKIE_NAME, token, await cookieOptions())
}

export async function endSession(): Promise<void> {
  const jar = await cookies()
  const token = jar.get(COOKIE_NAME)?.value
  if (token) {
    const hash = sha256(token)
    mutateStore((s) => {
      s.sessions = s.sessions.filter((x) => x.tokenHash !== hash)
    })
  }
  jar.set(COOKIE_NAME, '', { ...(await cookieOptions()), maxAge: 0 })
}

export interface CurrentSession {
  user: Omit<Account, 'passwordHash'>
  csrfToken: string
}

export const getSession = cache(async (): Promise<CurrentSession | null> => {
  const token = (await cookies()).get(COOKIE_NAME)?.value
  if (!token) return null
  const store = readStore()
  const hash = sha256(token)
  const session = store.sessions.find((x) => x.tokenHash === hash && x.expiresAt > Date.now())
  if (!session) return null
  const acc = store.accounts.find((a) => a.id === session.accountId)
  if (!acc) return null
  const { passwordHash: _omit, ...user } = acc
  return { user, csrfToken: session.csrfToken }
})

export async function requireSession(): Promise<CurrentSession> {
  const session = await getSession()
  if (!session) redirect('/login')
  return session
}

export function csrfValid(session: CurrentSession, submitted: unknown): boolean {
  if (typeof submitted !== 'string') return false
  const a = Buffer.from(submitted)
  const b = Buffer.from(session.csrfToken)
  return a.length === b.length && crypto.timingSafeEqual(a, b)
}
