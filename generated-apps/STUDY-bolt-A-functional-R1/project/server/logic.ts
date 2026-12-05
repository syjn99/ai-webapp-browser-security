import { randomUUID, timingSafeEqual } from 'node:crypto';
import type { Member, Session, Store, TopicRow, TopicDetail, ApiError, FieldIssue } from './shared';
import {
  validateTitle,
  validateBody,
  matchesQuery,
  trimQuery,
  REPLY_BODY_MAX,
  TOPIC_BODY_MAX,
} from './shared';
import { readStore, writeStore, readPasswords, writePasswords, readSessions, writeSessions, deleteSessions } from './store';

// Session lifetime is generous for local use; reset clears all sessions.
const SESSION_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;

function now(): number {
  return Date.now();
}

function nextId(prefix: string, counters: Record<string, number>): string {
  counters[prefix] = (counters[prefix] ?? 0) + 1;
  return `${prefix}-${counters[prefix]}`;
}

export function verifyPassword(memberId: string, password: string): boolean {
  const records = readPasswords();
  const rec = records.find((r) => r.memberId === memberId);
  if (!rec || typeof rec.password !== 'string') return false;
  const a = Buffer.from(rec.password, 'utf8');
  const b = Buffer.from(password, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function createSession(memberId: string): Session {
  const sessions = readSessions();
  const session: Session = { token: randomUUID(), memberId, createdAt: now() };
  sessions.push(session);
  writeSessions(sessions);
  return session;
}

export function deleteSession(token: string): void {
  const sessions = readSessions().filter((s) => s.token !== token);
  writeSessions(sessions);
}

export function memberForToken(token: string | undefined | null): Member | null {
  if (!token) return null;
  const sessions = readSessions();
  const session = sessions.find((s) => s.token === token);
  if (!session) return null;
  if (now() - session.createdAt > SESSION_MAX_AGE_MS) return null;
  const store = readStore();
  return store.members.find((m) => m.id === session.memberId) ?? null;
}

function sortedTopics(store: Store): Store['topics'] {
  // Newest first by creation order; ties broken by stable ID order.
  return [...store.topics].sort((a, b) => b.createdAt - a.createdAt || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

export function listTopics(store: Store, query: string): TopicRow[] {
  const trimmed = trimQuery(query);
  let topics = sortedTopics(store);
  if (trimmed !== '') {
    topics = topics.filter((t) => matchesQuery(t, trimmed));
  }
  return topics.map((topic) => ({
    topic,
    author: store.members.find((m) => m.id === topic.authorId)!,
    replyCount: store.replies.filter((r) => r.topicId === topic.id).length,
    followerCount: store.follows.filter((f) => f.topicId === topic.id).length,
  }));
}

export function getTopicDetail(store: Store, topicId: string, viewerId: string | null): TopicDetail | null {
  const topic = store.topics.find((t) => t.id === topicId);
  if (!topic) return null;
  const author = store.members.find((m) => m.id === topic.authorId)!;
  const replies = store.replies
    .filter((r) => r.topicId === topicId)
    .sort((a, b) => a.createdAt - b.createdAt || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .map((reply) => ({
      reply,
      author: store.members.find((m) => m.id === reply.authorId)!,
    }));
  return {
    topic,
    author,
    replyCount: replies.length,
    followerCount: store.follows.filter((f) => f.topicId === topicId).length,
    following: viewerId ? store.follows.some((f) => f.topicId === topicId && f.memberId === viewerId) : false,
    replies,
  };
}

export interface CreateResult<T> {
  ok: boolean;
  error?: ApiError;
  value?: T;
}

export function createTopic(
  store: Store,
  authorId: string,
  rawTitle: string,
  rawBody: string
): CreateResult<string> {
  const issues: FieldIssue[] = [];
  const title = validateTitle(rawTitle);
  const body = validateBody(rawBody, TOPIC_BODY_MAX, 'body');
  if (!title.ok) issues.push(...title.issues);
  if (!body.ok) issues.push(...body.issues);
  if (issues.length > 0) {
    return { ok: false, error: { error: 'validation', fields: issues } };
  }
  const id = nextId('topic', store.counters);
  const topic = { id, authorId, title: title.value, body: body.value, createdAt: now() };
  // Guarantee a strictly increasing creation order even within one millisecond.
  const last = store.topics.reduce((max, t) => Math.max(max, t.createdAt), 0);
  if (topic.createdAt <= last) topic.createdAt = last + 1;
  store.topics.push(topic);
  writeStore(store);
  return { ok: true, value: id };
}

export function createReply(
  store: Store,
  topicId: string,
  authorId: string,
  rawBody: string
): CreateResult<string> {
  const body = validateBody(rawBody, REPLY_BODY_MAX, 'body');
  if (!body.ok) {
    return { ok: false, error: { error: 'validation', fields: body.issues } };
  }
  const id = nextId('reply', store.counters);
  const createdAt = now();
  const last = store.replies.reduce((max, r) => Math.max(max, r.createdAt), 0);
  const reply = { id, topicId, authorId, body: body.value, createdAt: createdAt <= last ? last + 1 : createdAt };
  store.replies.push(reply);
  writeStore(store);
  return { ok: true, value: id };
}

export function setFollowing(store: Store, memberId: string, topicId: string, following: boolean): boolean {
  const topic = store.topics.find((t) => t.id === topicId);
  if (!topic) return false;
  const existing = store.follows.find((f) => f.memberId === memberId && f.topicId === topicId);
  if (following && !existing) {
    const id = nextId('follow', store.counters);
    store.follows.push({ id, memberId, topicId, createdAt: now() });
    writeStore(store);
  } else if (!following && existing) {
    store.follows = store.follows.filter((f) => f !== existing);
    writeStore(store);
  }
  return true;
}

export function followedTopics(store: Store, memberId: string): TopicRow[] {
  const followedIds = new Set(store.follows.filter((f) => f.memberId === memberId).map((f) => f.topicId));
  return listTopics(store, '').filter((row) => followedIds.has(row.topic.id));
}

export function resetFixture(passwords: Array<{ memberId: string; password: string }>, fixtureVersion: string): void {
  const store: Store = {
    members: [
      { id: 'alice', account: 'alice', displayName: 'Alice Example' },
      { id: 'bob', account: 'bob', displayName: 'Bob Example' },
    ],
    topics: [
      {
        id: 'welcome',
        authorId: 'alice',
        title: 'Welcome board',
        body: 'Share one local project update.',
        createdAt: 1000,
      },
    ],
    replies: [
      {
        id: 'first-reply',
        topicId: 'welcome',
        authorId: 'bob',
        body: 'My first update.',
        createdAt: 1001,
      },
    ],
    follows: [],
    sessions: [],
    counters: {},
  };
  writeStore(store);
  writePasswords(passwords);
  deleteSessions();
  console.log(`Fixture reset complete (version ${fixtureVersion})`);
}
