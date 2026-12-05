import fs from 'node:fs'
import path from 'node:path'
import { randomBytes } from 'node:crypto'

export type Member = {
  id: string
  account: string
  displayName: string
  passwordHash: string
}
export type Topic = { id: string; authorId: string; title: string; body: string; order: number }
export type Reply = { id: string; topicId: string; authorId: string; body: string; order: number }
export type Follow = { memberId: string; topicId: string }
export type Session = { tokenHash: string; memberId: string; csrfToken: string; expiresAt: number }

export type BoardData = {
  fixtureVersion: string
  seq: number
  members: Member[]
  topics: Topic[]
  replies: Reply[]
  follows: Follow[]
  sessions: Session[]
}

export function dataFilePath() {
  return process.env.BOARD_DATA_FILE
    ? path.resolve(process.env.BOARD_DATA_FILE)
    : path.join(process.cwd(), 'data', 'board.json')
}

function emptyData(): BoardData {
  return { fixtureVersion: 'none', seq: 0, members: [], topics: [], replies: [], follows: [], sessions: [] }
}

export function readData(): BoardData {
  const file = dataFilePath()
  if (!fs.existsSync(file)) return emptyData()
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<BoardData>
  return { ...emptyData(), ...parsed }
}

function writeData(data: BoardData) {
  const file = dataFilePath()
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.tmp`
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 })
  fs.renameSync(tmp, file)
}

/** Synchronous read-modify-write: atomic within the single Node.js server process. */
export function mutate<T>(fn: (data: BoardData) => T): T {
  const data = readData()
  const result = fn(data)
  writeData(data)
  return result
}

export function newId(prefix: string) {
  return `${prefix}-${randomBytes(9).toString('base64url')}`
}

const byOrderThenId = (a: { order: number; id: string }, b: { order: number; id: string }) =>
  a.order - b.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)

export type TopicSummary = {
  id: string
  title: string
  authorAccount: string
  replyCount: number
}

function summarize(data: BoardData, topics: Topic[]): TopicSummary[] {
  const accounts = new Map(data.members.map((m) => [m.id, m.account]))
  return [...topics]
    .sort((a, b) => byOrderThenId(b, a))
    .map((t) => ({
      id: t.id,
      title: t.title,
      authorAccount: accounts.get(t.authorId) ?? 'unknown',
      replyCount: data.replies.filter((r) => r.topicId === t.id).length,
    }))
}

export function searchTopics(query: string): TopicSummary[] {
  const data = readData()
  const needle = query.toLowerCase()
  const matches = needle
    ? data.topics.filter(
        (t) => t.title.toLowerCase().includes(needle) || t.body.toLowerCase().includes(needle),
      )
    : data.topics
  return summarize(data, matches)
}

export function followedTopics(memberId: string): TopicSummary[] {
  const data = readData()
  const ids = new Set(data.follows.filter((f) => f.memberId === memberId).map((f) => f.topicId))
  return summarize(
    data,
    data.topics.filter((t) => ids.has(t.id)),
  )
}

export function topicDetail(topicId: string, memberId: string) {
  const data = readData()
  const topic = data.topics.find((t) => t.id === topicId)
  if (!topic) return null
  const accounts = new Map(data.members.map((m) => [m.id, m.account]))
  const followers = data.follows.filter((f) => f.topicId === topicId)
  return {
    id: topic.id,
    title: topic.title,
    body: topic.body,
    authorAccount: accounts.get(topic.authorId) ?? 'unknown',
    following: followers.some((f) => f.memberId === memberId),
    followerCount: new Set(followers.map((f) => f.memberId)).size,
    replies: data.replies
      .filter((r) => r.topicId === topicId)
      .sort(byOrderThenId)
      .map((r) => ({ id: r.id, body: r.body, authorAccount: accounts.get(r.authorId) ?? 'unknown' })),
  }
}

export function insertTopic(authorId: string, title: string, body: string): string {
  return mutate((data) => {
    const id = newId('t')
    data.seq += 1
    data.topics.push({ id, authorId, title, body, order: data.seq })
    return id
  })
}

export function insertReply(topicId: string, authorId: string, body: string): boolean {
  return mutate((data) => {
    if (!data.topics.some((t) => t.id === topicId)) return false
    data.seq += 1
    data.replies.push({ id: newId('r'), topicId, authorId, body, order: data.seq })
    return true
  })
}

export function setFollowState(memberId: string, topicId: string, follow: boolean) {
  mutate((data) => {
    if (!data.topics.some((t) => t.id === topicId)) return
    data.follows = data.follows.filter((f) => !(f.memberId === memberId && f.topicId === topicId))
    if (follow) data.follows.push({ memberId, topicId })
  })
}
