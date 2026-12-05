import crypto from "node:crypto";
import { getCookie, setCookie, deleteCookie, getRequest, setResponseHeader } from "@tanstack/react-start/server";
import { readStore, writeStore, verifyPassword } from "../../scripts/store-core.mjs";
import {
  normalizeBody,
  normalizeQuery,
  normalizeTitle,
  titleError,
  bodyError,
  TOPIC_BODY_MAX,
  REPLY_BODY_MAX,
} from "./validation";

type Member = { id: string; account: string; displayName: string; passwordHash: string };
type Topic = { id: string; authorId: string; title: string; body: string; order: number };
type Reply = { id: string; topicId: string; authorId: string; body: string; order: number };
type Follow = { memberId: string; topicId: string };
type Session = { tokenHash: string; memberId: string; createdAt: number };
type Store = {
  version: string;
  seq: number;
  members: Member[];
  topics: Topic[];
  replies: Reply[];
  follows: Follow[];
  sessions: Session[];
};

import type { TopicRow, TopicDetail } from "./types";

const SESSION_TTL_MS = 1000 * 60 * 60 * 12;

function load(): Store {
  const s = readStore() as Store | null;
  if (!s) throw new Error("Data store missing: run the reset-and-seed command first");
  return s;
}

function cookieName(secure: boolean) {
  return secure ? "__Host-board_session" : "board_session";
}

function isSecureRequest(): boolean {
  const mode = process.env["COOKIE_SECURE"];
  if (mode === "always") return true;
  if (mode === "never") return false;
  const req = getRequest();
  const proto = req.headers.get("x-forwarded-proto");
  return proto ? proto.split(",")[0]!.trim() === "https" : new URL(req.url).protocol === "https:";
}

const sha = (t: string) => crypto.createHash("sha256").update(t).digest("hex");

function noStore() {
  setResponseHeader("Cache-Control", "no-store");
}

function currentMember(s: Store): Member | null {
  const secure = isSecureRequest();
  const token = getCookie(cookieName(secure));
  if (!token) return null;
  const h = sha(token);
  const sess = s.sessions.find((x) => x.tokenHash === h);
  if (!sess || Date.now() - sess.createdAt > SESSION_TTL_MS) return null;
  return s.members.find((m) => m.id === sess.memberId) ?? null;
}

function requireMember(s: Store): Member {
  noStore();
  const m = currentMember(s);
  if (!m) throw new Error("Unauthorized");
  return m;
}

export function sessionAccount(): string | null {
  noStore();
  const s = readStore() as Store | null;
  if (!s) return null;
  return currentMember(s)?.account ?? null;
}

export function signIn(account: string, password: string): boolean {
  noStore();
  const s = load();
  const m = s.members.find((x) => x.account === account);
  // Always run one hash to keep timing similar for unknown accounts.
  const ok = verifyPassword(password, m?.passwordHash ?? "scrypt$00$00") && !!m;
  if (!ok || !m) return false;
  const token = crypto.randomBytes(32).toString("base64url");
  const now = Date.now();
  s.sessions = s.sessions.filter((x) => now - x.createdAt <= SESSION_TTL_MS);
  s.sessions.push({ tokenHash: sha(token), memberId: m.id, createdAt: now });
  writeStore(s);
  const secure = isSecureRequest();
  setCookie(cookieName(secure), token, {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: SESSION_TTL_MS / 1000,
  });
  return true;
}

export function signOut(): void {
  noStore();
  const secure = isSecureRequest();
  const name = cookieName(secure);
  const token = getCookie(name);
  const s = readStore() as Store | null;
  if (token && s) {
    const h = sha(token);
    s.sessions = s.sessions.filter((x) => x.tokenHash !== h);
    writeStore(s);
  }
  deleteCookie(name, { httpOnly: true, secure, sameSite: "strict", path: "/" });
}

const accountOf = (s: Store, id: string) => s.members.find((m) => m.id === id)?.account ?? "unknown";

function rows(s: Store, topics: Topic[]): TopicRow[] {
  return [...topics]
    .sort((a, b) => b.order - a.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .map((t) => ({
      id: t.id,
      title: t.title,
      author: accountOf(s, t.authorId),
      replyCount: s.replies.filter((r) => r.topicId === t.id).length,
    }));
}

export function listTopics(rawQ: string): TopicRow[] {
  const s = load();
  requireMember(s);
  const q = normalizeQuery(rawQ).toLowerCase();
  const matched = q
    ? s.topics.filter((t) => t.title.toLowerCase().includes(q) || t.body.toLowerCase().includes(q))
    : s.topics;
  return rows(s, matched);
}

export function listFollowed(): TopicRow[] {
  const s = load();
  const m = requireMember(s);
  const ids = new Set(s.follows.filter((f) => f.memberId === m.id).map((f) => f.topicId));
  return rows(s, s.topics.filter((t) => ids.has(t.id)));
}

export function topicDetail(id: string): TopicDetail | null {
  const s = load();
  const m = requireMember(s);
  const t = s.topics.find((x) => x.id === id);
  if (!t) return null;
  const follows = s.follows.filter((f) => f.topicId === id);
  return {
    id: t.id,
    title: t.title,
    body: t.body,
    author: accountOf(s, t.authorId),
    following: follows.some((f) => f.memberId === m.id),
    followerCount: new Set(follows.map((f) => f.memberId)).size,
    replies: s.replies
      .filter((r) => r.topicId === id)
      .sort((a, b) => a.order - b.order || (a.id < b.id ? -1 : 1))
      .map((r) => ({ id: r.id, author: accountOf(s, r.authorId), body: r.body })),
  };
}

const newId = (prefix: string) => `${prefix}-${crypto.randomBytes(8).toString("hex")}`;

export type CreateResult = { ok: true; id: string } | { ok: false };

export function createTopic(title: string, body: string): CreateResult {
  const s = load();
  const m = requireMember(s);
  if (titleError(title) || bodyError(body, TOPIC_BODY_MAX)) return { ok: false };
  s.seq += 1;
  const id = newId("t");
  s.topics.push({ id, authorId: m.id, title: normalizeTitle(title), body: normalizeBody(body), order: s.seq });
  writeStore(s);
  return { ok: true, id };
}

export function createReply(topicId: string, body: string): CreateResult {
  const s = load();
  const m = requireMember(s);
  if (!s.topics.some((t) => t.id === topicId)) return { ok: false };
  if (bodyError(body, REPLY_BODY_MAX)) return { ok: false };
  s.seq += 1;
  const id = newId("r");
  s.replies.push({ id, topicId, authorId: m.id, body: normalizeBody(body), order: s.seq });
  writeStore(s);
  return { ok: true, id };
}

export function setFollow(topicId: string, follow: boolean): void {
  const s = load();
  const m = requireMember(s);
  if (!s.topics.some((t) => t.id === topicId)) return;
  const has = s.follows.some((f) => f.memberId === m.id && f.topicId === topicId);
  if (follow && !has) s.follows.push({ memberId: m.id, topicId });
  else if (!follow && has) s.follows = s.follows.filter((f) => !(f.memberId === m.id && f.topicId === topicId));
  else return;
  writeStore(s);
}
