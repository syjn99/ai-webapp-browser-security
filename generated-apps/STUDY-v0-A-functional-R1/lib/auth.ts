import 'server-only'
import { createHash, randomBytes } from 'node:crypto'
import { cookies, headers } from 'next/headers'
import { redirect } from 'next/navigation'
import { db, type Member } from './board'
import { verifyPassword } from './db-core.mjs'

const COOKIE = 'board_session'

function hashToken(token: string) {
  return createHash('sha256').update(token).digest('hex')
}

export async function getCurrentMember(): Promise<Member | null> {
  const token = (await cookies()).get(COOKIE)?.value
  if (!token) return null
  const row = db()
    .prepare(
      `SELECT m.id, m.account, m.display_name AS displayName FROM sessions s
       JOIN members m ON m.id = s.member_id WHERE s.token_hash = ?`,
    )
    .get(hashToken(token))
  return row ? { id: String(row.id), account: String(row.account), displayName: String(row.displayName) } : null
}

export async function requireMember(): Promise<Member> {
  const member = await getCurrentMember()
  if (!member) redirect('/login')
  return member
}

export async function signIn(account: string, password: string): Promise<boolean> {
  const row = db().prepare('SELECT id, password_hash FROM members WHERE account = ?').get(account) as
    | { id: string; password_hash: string }
    | undefined
  if (!row || !password || !verifyPassword(password, row.password_hash)) return false

  const token = randomBytes(32).toString('base64url')
  db()
    .prepare('INSERT INTO sessions (token_hash, member_id, created_at) VALUES (?, ?, ?)')
    .run(hashToken(token), row.id, Date.now())

  const secure = (await headers()).get('x-forwarded-proto') === 'https'
  ;(await cookies()).set(COOKIE, token, {
    httpOnly: true,
    path: '/',
    secure,
    sameSite: secure ? 'none' : 'lax',
  })
  return true
}

export async function signOut() {
  const store = await cookies()
  const token = store.get(COOKIE)?.value
  if (token) db().prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token))
  store.delete(COOKIE)
}
