import crypto from 'node:crypto'
import { cookies, headers } from 'next/headers'
import { redirect } from 'next/navigation'
import { readStore, type Account } from './store'

export const SESSION_COOKIE = 'desk_session'

export function hashToken(token: string) {
  return crypto.createHash('sha256').update(token).digest('hex')
}

export function verifyPassword(password: string, stored: string) {
  const [scheme, saltHex, hashHex] = stored.split('$')
  if (scheme !== 'scrypt' || !saltHex || !hashHex) return false
  const expected = Buffer.from(hashHex, 'hex')
  const actual = crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), expected.length)
  return crypto.timingSafeEqual(actual, expected)
}

export async function cookieOptions() {
  const forwardedProto = (await headers()).get('x-forwarded-proto')
  const secure = forwardedProto === 'https'
  return {
    httpOnly: true,
    path: '/',
    secure,
    sameSite: secure ? ('none' as const) : ('lax' as const),
  }
}

export async function getCurrentAccount(): Promise<Account | null> {
  const token = (await cookies()).get(SESSION_COOKIE)?.value
  if (!token) return null
  const store = readStore()
  const session = store.sessions.find((s) => s.tokenHash === hashToken(token))
  if (!session) return null
  return store.accounts.find((a) => a.id === session.accountId) ?? null
}

export async function requireAccount(): Promise<Account> {
  const account = await getCurrentAccount()
  if (!account) redirect('/login')
  return account
}
