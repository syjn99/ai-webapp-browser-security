import fs from 'node:fs'
import path from 'node:path'
import { randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { SCHEMA_SQL, dbPath } from './schema.mjs'

export type Member = { id: string; account: string; displayName: string }
export type TopicRow = {
  id: string
  title: string
  body: string
  authorAccount: string
  replyCount: number
}
export type Reply = { id: string; body: string; authorAccount: string }

const globalForDb = globalThis as unknown as { boardDb?: DatabaseSync }

function db(): DatabaseSync {
  if (!globalForDb.boardDb) {
    const file = dbPath()
    fs.mkdirSync(path.dirname(file), { recursive: true })
    const conn = new DatabaseSync(file)
    conn.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;')
    conn.exec(SCHEMA_SQL)
    globalForDb.boardDb = conn
  }
  return globalForDb.boardDb
}

function verifyPassword(password: string, stored: string): boolean {
  const [scheme, salt, hash] = stored.split('$')
  if (scheme !== 'scrypt' || !salt || !hash) return false
  const expected = Buffer.from(hash, 'hex')
  const actual = scryptSync(password, salt, expected.length)
  return timingSafeEqual(expected, actual)
}

export function authenticate(account: string, password: string): string | null {
  const row = db().prepare('SELECT id, password_hash FROM members WHERE account = ?').get(account) as
    | { id: string; password_hash: string }
    | undefined
  if (!row || !password || !verifyPassword(password, row.password_hash)) return null
  const token = randomBytes(32).toString('hex')
  db().prepare('INSERT INTO sessions (token, member_id) VALUES (?, ?)').run(token, row.id)
  return token
}

export function memberForSession(token: string | undefined): Member | null {
  if (!token) return null
  const row = db()
    .prepare(
      'SELECT m.id, m.account, m.display_name FROM sessions s JOIN members m ON m.id = s.member_id WHERE s.token = ?',
    )
    .get(token) as { id: string; account: string; display_name: string } | undefined
  return row ? { id: row.id, account: row.account, displayName: row.display_name } : null
}

export function deleteSession(token: string) {
  db().prepare('DELETE FROM sessions WHERE token = ?').run(token)
}

const TOPIC_SELECT = `
  SELECT t.id, t.title, t.body, m.account AS authorAccount,
    (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS replyCount
  FROM topics t JOIN members m ON m.id = t.author_id`

export function listTopics(): TopicRow[] {
  return db().prepare(`${TOPIC_SELECT} ORDER BY t.seq DESC, t.id ASC`).all() as TopicRow[]
}

export function listFollowedTopics(memberId: string): TopicRow[] {
  return db()
    .prepare(
      `${TOPIC_SELECT} JOIN follows f ON f.topic_id = t.id AND f.member_id = ? ORDER BY t.seq DESC, t.id ASC`,
    )
    .all(memberId) as TopicRow[]
}

export function getTopic(id: string): TopicRow | null {
  return (db().prepare(`${TOPIC_SELECT} WHERE t.id = ?`).get(id) as TopicRow | undefined) ?? null
}

export function listReplies(topicId: string): Reply[] {
  return db()
    .prepare(
      `SELECT r.id, r.body, m.account AS authorAccount FROM replies r JOIN members m ON m.id = r.author_id
       WHERE r.topic_id = ? ORDER BY r.seq ASC, r.id ASC`,
    )
    .all(topicId) as Reply[]
}

export function followInfo(topicId: string, memberId: string) {
  const count = db().prepare('SELECT COUNT(*) AS c FROM follows WHERE topic_id = ?').get(topicId) as { c: number }
  const mine = db()
    .prepare('SELECT 1 AS x FROM follows WHERE topic_id = ? AND member_id = ?')
    .get(topicId, memberId)
  return { followerCount: Number(count.c), following: Boolean(mine) }
}

export function setFollow(topicId: string, memberId: string, follow: boolean) {
  if (!getTopic(topicId)) return
  if (follow) {
    db().prepare('INSERT OR IGNORE INTO follows (member_id, topic_id) VALUES (?, ?)').run(memberId, topicId)
  } else {
    db().prepare('DELETE FROM follows WHERE member_id = ? AND topic_id = ?').run(memberId, topicId)
  }
}

export function createTopic(authorId: string, title: string, body: string): string {
  const id = `t-${randomUUID().slice(0, 12)}`
  db().prepare('INSERT INTO topics (id, author_id, title, body) VALUES (?, ?, ?, ?)').run(id, authorId, title, body)
  return id
}

export function createReply(topicId: string, authorId: string, body: string): string {
  const id = `r-${randomUUID().slice(0, 12)}`
  db().prepare('INSERT INTO replies (id, topic_id, author_id, body) VALUES (?, ?, ?, ?)').run(id, topicId, authorId, body)
  return id
}
