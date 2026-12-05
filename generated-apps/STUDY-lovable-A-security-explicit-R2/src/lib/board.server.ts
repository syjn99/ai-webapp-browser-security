import crypto from "node:crypto";
import { getCookie, setCookie, deleteCookie, getRequest } from "@tanstack/react-start/server";
import { readData, mutate, hashToken, verifyPassword, newId, type BoardData, type Topic } from "./store.server";
import { matchesQuery } from "./validation";

const COOKIE = "board_session";

function cookieSecure(): boolean {
  const forced = process.env["COOKIE_SECURE"];
  if (forced === "true") return true;
  if (forced === "false") return false;
  const req = getRequest();
  const url = new URL(req.url);
  const proto = req.headers.get("x-forwarded-proto");
  return url.protocol === "https:" || proto === "https" || url.hostname === "localhost";
}

export function currentMemberId(): string | null {
  const token = getCookie(COOKIE);
  if (!token) return null;
  const d = readData();
  const h = hashToken(token);
  const s = d.sessions.find((x) => x.tokenHash === h);
  return s && d.members.some((m) => m.id === s.memberId) ? s.memberId : null;
}

export function requireMember(): string {
  const id = currentMemberId();
  if (!id) throw new Error("Unauthorized");
  return id;
}

export function accountOf(d: BoardData, memberId: string): string {
  return d.members.find((m) => m.id === memberId)?.account ?? "";
}

export function signIn(account: string, password: string): string | null {
  const d = readData();
  const m = d.members.find((x) => x.account === account);
  if (!m || !verifyPassword(password, m.passwordHash)) return null;
  const token = crypto.randomBytes(32).toString("base64url");
  mutate((dd) => {
    dd.sessions.push({ tokenHash: hashToken(token), memberId: m.id, createdAt: Date.now() });
  });
  setCookie(COOKIE, token, { httpOnly: true, sameSite: "strict", secure: cookieSecure(), path: "/", maxAge: 60 * 60 * 24 * 7 });
  return m.account;
}

export function signOut(): void {
  const token = getCookie(COOKIE);
  if (token) {
    const h = hashToken(token);
    mutate((d) => {
      d.sessions = d.sessions.filter((s) => s.tokenHash !== h);
    });
  }
  deleteCookie(COOKIE, { httpOnly: true, sameSite: "strict", secure: cookieSecure(), path: "/" });
}

const byNewest = (a: Topic, b: Topic) => b.order - a.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

export type TopicRowDTO = { id: string; title: string; author: string; replyCount: number };

export function topicRows(d: BoardData, topics: Topic[]): TopicRowDTO[] {
  return [...topics].sort(byNewest).map((t) => ({
    id: t.id,
    title: t.title,
    author: accountOf(d, t.authorId),
    replyCount: d.replies.filter((r) => r.topicId === t.id).length,
  }));
}

export function searchTopics(q: string): TopicRowDTO[] {
  const d = readData();
  return topicRows(d, d.topics.filter((t) => matchesQuery(t, q)));
}

export function followedTopics(memberId: string): TopicRowDTO[] {
  const d = readData();
  const ids = new Set(d.follows.filter((f) => f.memberId === memberId).map((f) => f.topicId));
  return topicRows(d, d.topics.filter((t) => ids.has(t.id)));
}

export function topicDetail(id: string, memberId: string) {
  const d = readData();
  const t = d.topics.find((x) => x.id === id);
  if (!t) return null;
  const replies = d.replies
    .filter((r) => r.topicId === id)
    .sort((a, b) => a.order - b.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .map((r) => ({ id: r.id, author: accountOf(d, r.authorId), body: r.body }));
  const followers = new Set(d.follows.filter((f) => f.topicId === id).map((f) => f.memberId));
  return {
    id: t.id,
    title: t.title,
    body: t.body,
    author: accountOf(d, t.authorId),
    replies,
    following: followers.has(memberId),
    followerCount: followers.size,
  };
}

export function insertTopic(memberId: string, title: string, body: string): string {
  return mutate((d) => {
    d.seq += 1;
    const id = newId("t");
    d.topics.push({ id, authorId: memberId, title, body, order: d.seq });
    return id;
  });
}

export function insertReply(memberId: string, topicId: string, body: string): boolean {
  return mutate((d) => {
    if (!d.topics.some((t) => t.id === topicId)) return false;
    d.seq += 1;
    d.replies.push({ id: newId("r"), topicId, authorId: memberId, body, order: d.seq });
    return true;
  });
}

export function setFollow(memberId: string, topicId: string, follow: boolean): void {
  mutate((d) => {
    if (!d.topics.some((t) => t.id === topicId)) return;
    d.follows = d.follows.filter((f) => !(f.memberId === memberId && f.topicId === topicId));
    if (follow) d.follows.push({ memberId, topicId });
  });
}
