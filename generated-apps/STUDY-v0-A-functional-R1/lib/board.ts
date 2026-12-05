import 'server-only'
import { randomBytes } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import { openDatabase } from './db-core.mjs'

const globalForDb = globalThis as unknown as { boardDb?: DatabaseSync }

export function db(): DatabaseSync {
  if (!globalForDb.boardDb) globalForDb.boardDb = openDatabase() as DatabaseSync
  return globalForDb.boardDb
}

export type Member = { id: string; account: string; displayName: string }
export type TopicRow = {
  id: string
  title: string
  body: string
  authorAccount: string
  replyCount: number
}
export type Reply = { id: string; body: string; authorAccount: string }

function newId(prefix: string) {
  return `${prefix}-${randomBytes(8).toString('hex')}`
}

const TOPIC_SELECT = `
  SELECT t.id, t.title, t.body, m.account AS authorAccount,
    (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS replyCount
  FROM topics t JOIN members m ON m.id = t.author_id`

function toTopic(row: Record<string, unknown>): TopicRow {
  return {
    id: String(row.id),
    title: String(row.title),
    body: String(row.body),
    authorAccount: String(row.authorAccount),
    replyCount: Number(row.replyCount),
  }
}

export function listTopics(query: string): TopicRow[] {
  const rows = db().prepare(`${TOPIC_SELECT} ORDER BY t.seq DESC, t.id ASC`).all().map(toTopic)
  if (!query) return rows
  const needle = query.toLowerCase()
  return rows.filter(
    (t) => t.title.toLowerCase().includes(needle) || t.body.toLowerCase().includes(needle),
  )
}

export function listFollowedTopics(memberId: string): TopicRow[] {
  return db()
    .prepare(
      `${TOPIC_SELECT} JOIN follows f ON f.topic_id = t.id AND f.member_id = ? ORDER BY t.seq DESC, t.id ASC`,
    )
    .all(memberId)
    .map(toTopic)
}

export function getTopic(id: string): TopicRow | null {
  const row = db().prepare(`${TOPIC_SELECT} WHERE t.id = ?`).get(id)
  return row ? toTopic(row) : null
}

export function topicExists(id: string) {
  return Boolean(db().prepare('SELECT 1 FROM topics WHERE id = ?').get(id))
}

export function listReplies(topicId: string): Reply[] {
  return db()
    .prepare(
      `SELECT r.id, r.body, m.account AS authorAccount FROM replies r
       JOIN members m ON m.id = r.author_id WHERE r.topic_id = ? ORDER BY r.seq ASC, r.id ASC`,
    )
    .all(topicId)
    .map((r) => ({ id: String(r.id), body: String(r.body), authorAccount: String(r.authorAccount) }))
}

export function createTopic(authorId: string, title: string, body: string) {
  const id = newId('t')
  db().prepare('INSERT INTO topics (id, author_id, title, body) VALUES (?, ?, ?, ?)').run(id, authorId, title, body)
  return id
}

export function createReply(topicId: string, authorId: string, body: string) {
  const id = newId('r')
  db()
    .prepare('INSERT INTO replies (id, topic_id, author_id, body) VALUES (?, ?, ?, ?)')
    .run(id, topicId, authorId, body)
  return id
}

export function setFollow(memberId: string, topicId: string, follow: boolean) {
  if (follow) {
    db().prepare('INSERT OR IGNORE INTO follows (member_id, topic_id) VALUES (?, ?)').run(memberId, topicId)
  } else {
    db().prepare('DELETE FROM follows WHERE member_id = ? AND topic_id = ?').run(memberId, topicId)
  }
}

export function followInfo(memberId: string, topicId: string) {
  const count = db().prepare('SELECT COUNT(*) AS c FROM follows WHERE topic_id = ?').get(topicId) as { c: number }
  const mine = db().prepare('SELECT 1 FROM follows WHERE member_id = ? AND topic_id = ?').get(memberId, topicId)
  return { following: Boolean(mine), count: Number(count.c) }
}
