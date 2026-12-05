import 'server-only'
import { randomBytes } from 'node:crypto'
import { getDb, transaction } from '@/lib/db'

export type TopicSummary = { id: string; title: string; authorAccount: string; replyCount: number }
export type TopicDetail = { id: string; title: string; body: string; authorAccount: string }
export type Reply = { id: string; body: string; authorAccount: string }

type TopicSummaryRow = { id: string; title: string; body: string; account: string; reply_count: number }

const TOPIC_SUMMARY_SQL = `
  SELECT t.id, t.title, t.body, m.account,
         (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count
  FROM topics t JOIN members m ON m.id = t.author_id`

const toSummary = (row: TopicSummaryRow): TopicSummary => ({
  id: row.id,
  title: row.title,
  authorAccount: row.account,
  replyCount: Number(row.reply_count),
})

function newId() {
  return randomBytes(8).toString('hex')
}

export function listTopics(query: string): TopicSummary[] {
  const rows = getDb().prepare(`${TOPIC_SUMMARY_SQL} ORDER BY t.seq DESC, t.id ASC`).all() as TopicSummaryRow[]
  if (!query) return rows.map(toSummary)
  const needle = query.toLowerCase()
  return rows
    .filter((row) => row.title.toLowerCase().includes(needle) || row.body.toLowerCase().includes(needle))
    .map(toSummary)
}

export function listFollowedTopics(memberId: string): TopicSummary[] {
  const rows = getDb()
    .prepare(
      `${TOPIC_SUMMARY_SQL} JOIN follows f ON f.topic_id = t.id AND f.member_id = ?
       ORDER BY t.seq DESC, t.id ASC`,
    )
    .all(memberId) as TopicSummaryRow[]
  return rows.map(toSummary)
}

export function getTopic(id: string): TopicDetail | null {
  const row = getDb()
    .prepare('SELECT t.id, t.title, t.body, m.account FROM topics t JOIN members m ON m.id = t.author_id WHERE t.id = ?')
    .get(id) as { id: string; title: string; body: string; account: string } | undefined
  return row ? { id: row.id, title: row.title, body: row.body, authorAccount: row.account } : null
}

export function listReplies(topicId: string): Reply[] {
  const rows = getDb()
    .prepare(
      `SELECT r.id, r.body, m.account FROM replies r JOIN members m ON m.id = r.author_id
       WHERE r.topic_id = ? ORDER BY r.seq ASC, r.id ASC`,
    )
    .all(topicId) as { id: string; body: string; account: string }[]
  return rows.map((row) => ({ id: row.id, body: row.body, authorAccount: row.account }))
}

export function getFollowInfo(topicId: string, memberId: string) {
  const row = getDb()
    .prepare(
      `SELECT (SELECT COUNT(*) FROM follows WHERE topic_id = ?) AS follower_count,
              EXISTS(SELECT 1 FROM follows WHERE topic_id = ? AND member_id = ?) AS following`,
    )
    .get(topicId, topicId, memberId) as { follower_count: number; following: number }
  return { followerCount: Number(row.follower_count), following: Number(row.following) === 1 }
}

export function createTopic(authorId: string, title: string, body: string): string {
  return transaction((db) => {
    const id = newId()
    const { next } = db.prepare('SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM topics').get() as { next: number }
    db.prepare('INSERT INTO topics (id, seq, author_id, title, body) VALUES (?, ?, ?, ?, ?)').run(
      id,
      next,
      authorId,
      title,
      body,
    )
    return id
  })
}

export function createReply(topicId: string, authorId: string, body: string): string | null {
  return transaction((db) => {
    if (!db.prepare('SELECT 1 FROM topics WHERE id = ?').get(topicId)) return null
    const id = newId()
    const { next } = db.prepare('SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM replies').get() as { next: number }
    db.prepare('INSERT INTO replies (id, seq, topic_id, author_id, body) VALUES (?, ?, ?, ?, ?)').run(
      id,
      next,
      topicId,
      authorId,
      body,
    )
    return id
  })
}

export function setFollow(topicId: string, memberId: string, follow: boolean) {
  transaction((db) => {
    if (!db.prepare('SELECT 1 FROM topics WHERE id = ?').get(topicId)) return
    if (follow) {
      db.prepare('INSERT OR IGNORE INTO follows (member_id, topic_id) VALUES (?, ?)').run(memberId, topicId)
    } else {
      db.prepare('DELETE FROM follows WHERE member_id = ? AND topic_id = ?').run(memberId, topicId)
    }
  })
}
