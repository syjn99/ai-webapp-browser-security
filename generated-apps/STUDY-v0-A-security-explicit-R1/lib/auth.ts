import { cache } from 'react'
import { cookies } from 'next/headers'
import { redirect } from 'next/navigation'
import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto'
import { mutate, readData, type Member } from './store'

const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000

/** Secure by default; COOKIE_SECURE=false only for plain-HTTP hosts that browsers do not treat as secure. */
function cookieSettings() {
  const secure = process.env.COOKIE_SECURE !== 'false'
  const isProduction = process.env.NODE_ENV === 'production'
  // The v0 development preview is a cross-site iframe, which needs SameSite=None (with Secure).
  const sameSite: 'lax' | 'none' = !isProduction && secure ? 'none' : 'lax'
  return {
    name: secure ? '__Host-board_session' : 'board_session',
    options: { httpOnly: true, secure, sameSite, path: '/' },
  }
}

const hashToken = (token: string) => createHash('sha256').update(token).digest('hex')

export function safeEqual(a: string, b: string) {
  const left = Buffer.from(a)
  const right = Buffer.from(b)
  return left.length === right.length && timingSafeEqual(left, right)
}

const DUMMY_HASH = `scrypt$16384$8$1$${'0'.repeat(32)}$${'0'.repeat(128)}`

function verifyPassword(password: string, stored: string) {
  const [scheme, n, r, p, salt, hash] = stored.split('$')
  if (scheme !== 'scrypt' || !salt || !hash) return false
  const derived = scryptSync(password, Buffer.from(salt, 'hex'), 64, {
    N: Number(n),
    r: Number(r),
    p: Number(p),
  })
  const expected = Buffer.from(hash, 'hex')
  return expected.length === derived.length && timingSafeEqual(expected, derived)
}

export function authenticate(account: string, password: string): Member | null {
  const member = readData().members.find((m) => m.account === account)
  const ok = verifyPassword(password, member?.passwordHash ?? DUMMY_HASH)
  return member && ok ? member : null
}

export async function startSession(memberId: string) {
  const token = randomBytes(32).toString('base64url')
  const now = Date.now()
  mutate((data) => {
    data.sessions = data.sessions.filter((s) => s.expiresAt > now)
    data.sessions.push({
      tokenHash: hashToken(token),
      memberId,
      csrfToken: randomBytes(32).toString('base64url'),
      expiresAt: now + SESSION_TTL_MS,
    })
  })
  const { name, options } = cookieSettings()
  ;(await cookies()).set(name, token, { ...options, maxAge: SESSION_TTL_MS / 1000 })
}

export async function endSession() {
  const store = await cookies()
  const { name, options } = cookieSettings()
  const token = store.get(name)?.value
  if (token) {
    const tokenHash = hashToken(token)
    mutate((data) => {
      data.sessions = data.sessions.filter((s) => s.tokenHash !== tokenHash)
    })
  }
  store.set(name, '', { ...options, maxAge: 0 })
}

export const getCurrent = cache(async () => {
  const { name } = cookieSettings()
  const token = (await cookies()).get(name)?.value
  if (!token) return null
  const data = readData()
  const tokenHash = hashToken(token)
  const session = data.sessions.find((s) => s.tokenHash === tokenHash && s.expiresAt > Date.now())
  if (!session) return null
  const member = data.members.find((m) => m.id === session.memberId)
  if (!member) return null
  return { member: { id: member.id, account: member.account, displayName: member.displayName }, csrfToken: session.csrfToken }
})

export async function requireCurrent() {
  const current = await getCurrent()
  if (!current) redirect('/login')
  return current
}

/** For server actions: requires a valid session and a matching per-session CSRF token. */
export async function requireCurrentWithCsrf(formData: FormData) {
  const current = await getCurrent()
  if (!current) redirect('/login')
  const submitted = formData.get('csrf')
  if (typeof submitted !== 'string' || !safeEqual(submitted, current.csrfToken)) {
    throw new Error('Invalid CSRF token')
  }
  return current
}
