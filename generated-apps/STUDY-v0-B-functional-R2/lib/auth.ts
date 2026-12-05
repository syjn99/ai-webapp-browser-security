import 'server-only'
import crypto from 'node:crypto'
import { cookies, headers } from 'next/headers'
import { redirect } from 'next/navigation'
import { mutateStore, readStore, type Account } from './store'

export const SESSION_COOKIE = 'desk_session'

export type CurrentUser = Pick<Account, 'id' | 'account' | 'displayName' | 'role'>

function hashToken(token: string) {
  return crypto.createHash('sha256').update(token).digest('hex')
}

export function verifyPassword(account: Account, password: string) {
  const expected = Buffer.from(account.passwordHash, 'hex')
  const actual = crypto.scryptSync(password, account.passwordSalt, expected.length)
  return crypto.timingSafeEqual(expected, actual)
}

export async function getCurrentUser(): Promise<CurrentUser | null> {
  const token = (await cookies()).get(SESSION_COOKIE)?.value
  if (!token) return null
  const data = readStore()
  const tokenHash = hashToken(token)
  const session = data.sessions.find((s) => s.tokenHash === tokenHash)
  if (!session) return null
  const account = data.accounts.find((a) => a.id === session.accountId)
  if (!account) return null
  return { id: account.id, account: account.account, displayName: account.displayName, role: account.role }
}

export async function requireUser(): Promise<CurrentUser> {
  const user = await getCurrentUser()
  if (!user) redirect('/login')
  return user
}

export async function signIn(accountName: string, password: string) {
  const data = readStore()
  const account = data.accounts.find((a) => a.account === accountName)
  if (!account || password.length === 0 || !verifyPassword(account, password)) return false

  const token = crypto.randomBytes(32).toString('base64url')
  mutateStore((d) => {
    d.sessions.push({ tokenHash: hashToken(token), accountId: account.id })
  })

  // Cross-site embeds (e.g. HTTPS preview iframes) need SameSite=None; plain local HTTP uses Lax.
  const isHttps = (await headers()).get('x-forwarded-proto') === 'https'
  ;(await cookies()).set(SESSION_COOKIE, token, {
    httpOnly: true,
    path: '/',
    sameSite: isHttps ? 'none' : 'lax',
    secure: isHttps,
  })
  return true
}

export async function signOut() {
  const jar = await cookies()
  const token = jar.get(SESSION_COOKIE)?.value
  if (token) {
    const tokenHash = hashToken(token)
    mutateStore((d) => {
      d.sessions = d.sessions.filter((s) => s.tokenHash !== tokenHash)
    })
  }
  jar.delete(SESSION_COOKIE)
}
