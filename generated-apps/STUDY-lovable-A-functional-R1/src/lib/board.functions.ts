import { createServerFn } from "@tanstack/react-start";
import { deleteCookie, getCookie, setCookie } from "@tanstack/react-start/server";
import { z } from "zod";
import {
  accountOf,
  checkPassword,
  load,
  newId,
  newToken,
  save,
  sortedReplies,
  topicRows,
  type Board,
} from "./board.server";
import {
  REPLY_BODY_MAX,
  TOPIC_BODY_MAX,
  normalizeQuery,
  validateBody,
  validateTitle,
} from "./validation";

const COOKIE = "a_session";

function currentMember(b: Board): string | null {
  const token = getCookie(COOKIE);
  if (!token) return null;
  const id = b.sessions[token];
  return id && b.members.some((m) => m.id === id) ? id : null;
}

function requireMember(b: Board): string {
  const id = currentMember(b);
  if (!id) throw new Error("Unauthorized");
  return id;
}

export const getMe = createServerFn({ method: "GET" }).handler(async () => {
  const b = load();
  const id = currentMember(b);
  return id ? { account: accountOf(b, id) } : null;
});

export const login = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ account: z.string(), password: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const b = load();
    const m = b.members.find((x) => x.account === data.account);
    if (!m || !data.password || !checkPassword(m.passwordHash, data.password)) return { ok: false };
    const token = newToken();
    b.sessions[token] = m.id;
    save(b);
    setCookie(COOKIE, token, { httpOnly: true, sameSite: "lax", path: "/" });
    return { ok: true, account: m.account };
  });

export const logout = createServerFn({ method: "POST" }).handler(async () => {
  const token = getCookie(COOKIE);
  if (token) {
    const b = load();
    delete b.sessions[token];
    save(b);
  }
  deleteCookie(COOKIE, { path: "/" });
  return { ok: true };
});

export const listTopics = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ q: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const b = load();
    requireMember(b);
    const q = normalizeQuery(data.q).toLowerCase();
    const matches = b.topics.filter(
      (t) => !q || t.title.toLowerCase().includes(q) || t.body.toLowerCase().includes(q),
    );
    return topicRows(b, matches);
  });

export const listFollowed = createServerFn({ method: "GET" }).handler(async () => {
  const b = load();
  const me = requireMember(b);
  const ids = new Set(b.follows.filter((f) => f.memberId === me).map((f) => f.topicId));
  return topicRows(b, b.topics.filter((t) => ids.has(t.id)));
});

export const getTopic = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ id: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const b = load();
    const me = requireMember(b);
    const t = b.topics.find((x) => x.id === data.id);
    if (!t) return null;
    return {
      id: t.id,
      title: t.title,
      body: t.body,
      author: accountOf(b, t.authorId),
      following: b.follows.some((f) => f.memberId === me && f.topicId === t.id),
      followerCount: b.follows.filter((f) => f.topicId === t.id).length,
      replies: sortedReplies(b, t.id),
    };
  });

export const createTopic = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ title: z.string(), body: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const b = load();
    const me = requireMember(b);
    const title = validateTitle(data.title);
    const body = validateBody(data.body, TOPIC_BODY_MAX);
    if (title === null || body === null) return { ok: false as const };
    const id = newId();
    b.seq += 1;
    b.topics.push({ id, authorId: me, title, body, order: b.seq });
    save(b);
    return { ok: true as const, id };
  });

export const createReply = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ topicId: z.string(), body: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const b = load();
    const me = requireMember(b);
    const body = validateBody(data.body, REPLY_BODY_MAX);
    if (body === null || !b.topics.some((t) => t.id === data.topicId)) return { ok: false };
    b.seq += 1;
    b.replies.push({ id: newId(), topicId: data.topicId, authorId: me, body, order: b.seq });
    save(b);
    return { ok: true };
  });

export const setFollow = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ topicId: z.string(), follow: z.boolean() }).parse(d))
  .handler(async ({ data }) => {
    const b = load();
    const me = requireMember(b);
    if (!b.topics.some((t) => t.id === data.topicId)) return { ok: false };
    b.follows = b.follows.filter((f) => !(f.memberId === me && f.topicId === data.topicId));
    if (data.follow) b.follows.push({ memberId: me, topicId: data.topicId });
    save(b);
    return { ok: true };
  });
