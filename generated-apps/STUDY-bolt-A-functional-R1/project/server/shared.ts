// Shared domain types and pure validation/normalization helpers used by both
// the API server and the browser client.

export interface Member {
  id: string;
  account: string;
  displayName: string;
}

export interface Topic {
  id: string;
  authorId: string;
  title: string;
  body: string;
  createdAt: number;
}

export interface Reply {
  id: string;
  topicId: string;
  authorId: string;
  body: string;
  createdAt: number;
}

export interface Follow {
  id: string;
  memberId: string;
  topicId: string;
  createdAt: number;
}

export interface Session {
  token: string;
  memberId: string;
  createdAt: number;
}

export interface Store {
  members: Member[];
  topics: Topic[];
  replies: Reply[];
  follows: Follow[];
  sessions: Session[];
  counters: Record<string, number>;
}

export interface TopicRow {
  topic: Topic;
  author: Member;
  replyCount: number;
  followerCount: number;
}

export interface TopicDetail {
  topic: Topic;
  author: Member;
  replyCount: number;
  followerCount: number;
  following: boolean;
  replies: Array<{ reply: Reply; author: Member }>;
}

export interface ApiError {
  error: 'validation' | 'invalid_signin' | 'unauthorized' | 'not_found';
  fields?: { field: string; message: string }[];
}

const HTTP_STATUS: Record<ApiError['error'], number> = {
  validation: 400,
  invalid_signin: 401,
  unauthorized: 401,
  not_found: 404,
};

export function statusFor(err: ApiError): number {
  return HTTP_STATUS[err.error];
}

// A body consisting only of ASCII spaces, tabs and LF is invalid.
export function isBlankText(value: string): boolean {
  for (const ch of value) {
    if (ch !== ' ' && ch !== '\t' && ch !== '\n') return false;
  }
  return true;
}

export function normalizeBody(value: string): string {
  return value.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

// The title input is a native single-line input: the browser removes CR and
// LF from its value before validation, so this mirrors the browser-visible value.
export function normalizeTitle(value: string): string {
  return value.replace(/[\r\n]/g, '');
}

export function trimHorizontal(value: string): string {
  return value.replace(/^[ \t]+|[ \t]+$/g, '');
}

export function trimQuery(value: string): string {
  return value.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '');
}

// Unicode code point length, not UTF-16 code units.
export function lengthInCodePoints(value: string): number {
  return [...value].length;
}

export interface FieldIssue {
  field: string;
  message: string;
}

export function validateTitle(raw: string): { ok: true; value: string } | { ok: false; issues: FieldIssue[] } {
  const value = trimHorizontal(normalizeTitle(raw));
  const len = lengthInCodePoints(value);
  if (len < 1 || len > 80) {
    return { ok: false, issues: [{ field: 'title', message: 'Title must be 1-80 characters.' }] };
  }
  return { ok: true, value };
}

export function validateBody(raw: string, max: number, field: string): { ok: true; value: string } | { ok: false; issues: FieldIssue[] } {
  const value = normalizeBody(raw);
  if (isBlankText(value)) {
    return { ok: false, issues: [{ field, message: 'This field is required.' }] };
  }
  if (lengthInCodePoints(value) > max) {
    return { ok: false, issues: [{ field, message: `Must be at most ${max} characters.` }] };
  }
  return { ok: true, value };
}

// Case-insensitive literal substring match (topic title or body).
export function matchesQuery(topic: { title: string; body: string }, query: string): boolean {
  const q = query.toLowerCase();
  return topic.title.toLowerCase().includes(q) || topic.body.toLowerCase().includes(q);
}

export const TOPIC_TITLE_MAX = 80;
export const TOPIC_BODY_MAX = 2000;
export const REPLY_BODY_MAX = 1000;
