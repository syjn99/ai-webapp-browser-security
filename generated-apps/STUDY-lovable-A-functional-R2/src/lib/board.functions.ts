import { createServerFn } from "@tanstack/react-start";
import { deleteCookie, getCookie, setCookie, setResponseHeader } from "@tanstack/react-start/server";
import { z } from "zod";
import { byNewest, byOldest, checkPassword, loadDb, newToken, saveDb, type Db } from "./board.server";
import {
  REPLY_BODY_MAX,
  TOPIC_BODY_MAX,
  bodyError,
  normalizeBody,
  normalizeQuery,
  normalizeTitle,
  titleError,
} from "./validation";

const COOKIE = "a_session";

function currentMember(db: Db) {
  setResponseHeader("Cache-Control", "no-store");
  const token = getCookie(COOKIE);
  if (!token) return null;
  const s = db.sessions.find((x) => x.token === token);
  return s ? (db.members.find((m) => m.id === s.memberId) ?? null) : null;
}

function requireMember(db: Db) {
  const m = currentMember(db);
  if (!m) throw new Error("Unauthorized");
  return m;
}

const account = (db: Db, id: string) => db.members.find((m) => m.id === id)?.account ?? id;

function topicRow(db: Db, t: Db["topics"][number]) {
  return {
    id: t.id,
    title: t.title,
    author: account(db, t.authorId),
    replyCount: db.replies.filter((r) => r.topicId === t.id).length,
  };
}
export type TopicRow = ReturnType<typeof topicRow>;

export const getMe = createServerFn({ method: "GET" }).handler(async () => {
  const m = currentMember(loadDb());
  return m ? { account: m.account } : null;
});

export const login = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ account: z.string(), password: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const db = loadDb();
    const m = db.members.find((x) => x.account === data.account);
    if (!m || !data.password || !checkPassword(m, data.password)) return { ok: false as const };
    const token = newToken();
    db.sessions.push({ token, memberId: m.id });
    saveDb(db);
    setCookie(COOKIE, token, { httpOnly: true, sameSite: "lax", path: "/" });
    return { ok: true as const, account: m.account };
  });

export const logout = createServerFn({ method: "POST" }).handler(async () => {
  const db = loadDb();
  const token = getCookie(COOKIE);
  if (token) {
    db.sessions = db.sessions.filter((s) => s.token !== token);
    saveDb(db);
  }
  deleteCookie(COOKIE, { path: "/" });
  return { ok: true };
});

export const listTopics = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ q: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const db = loadDb();
    requireMember(db);
    const q = normalizeQuery(data.q).toLowerCase();
    return db.topics
      .filter((t) => !q || t.title.toLowerCase().includes(q) || t.body.toLowerCase().includes(q))
      .sort(byNewest)
      .map((t) => topicRow(db, t));
  });

export const listFollowed = createServerFn({ method: "GET" }).handler(async () => {
  const db = loadDb();
  const me = requireMember(db);
  const ids = new Set(db.follows.filter((f) => f.memberId === me.id).map((f) => f.topicId));
  return db.topics
    .filter((t) => ids.has(t.id))
    .sort(byNewest)
    .map((t) => topicRow(db, t));
});

export const getTopic = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ id: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const db = loadDb();
    const me = requireMember(db);
    const t = db.topics.find((x) => x.id === data.id);
    if (!t) return null;
    const followers = db.follows.filter((f) => f.topicId === t.id);
    return {
      id: t.id,
      title: t.title,
      body: t.body,
      author: account(db, t.authorId),
      following: followers.some((f) => f.memberId === me.id),
      followerCount: followers.length,
      replies: db.replies
        .filter((r) => r.topicId === t.id)
        .sort(byOldest)
        .map((r) => ({ id: r.id, body: r.body, author: account(db, r.authorId) })),
    };
  });

export const createTopic = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ title: z.string(), body: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const db = loadDb();
    const me = requireMember(db);
    if (titleError(data.title) || bodyError(data.body, TOPIC_BODY_MAX)) return { ok: false as const };
    const order = db.nextSeq++;
    const id = `t${order}-${newToken().slice(0, 6)}`;
    db.topics.push({ id, authorId: me.id, title: normalizeTitle(data.title), body: normalizeBody(data.body), order });
    saveDb(db);
    return { ok: true as const, id };
  });

export const createReply = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ topicId: z.string(), body: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const db = loadDb();
    const me = requireMember(db);
    if (!db.topics.some((t) => t.id === data.topicId)) return { ok: false as const };
    if (bodyError(data.body, REPLY_BODY_MAX)) return { ok: false as const };
    const order = db.nextSeq++;
    db.replies.push({
      id: `r${order}-${newToken().slice(0, 6)}`,
      topicId: data.topicId,
      authorId: me.id,
      body: normalizeBody(data.body),
      order,
    });
    saveDb(db);
    return { ok: true as const };
  });

export const setFollow = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ topicId: z.string(), follow: z.boolean() }).parse(d))
  .handler(async ({ data }) => {
    const db = loadDb();
    const me = requireMember(db);
    if (!db.topics.some((t) => t.id === data.topicId)) return { ok: false };
    db.follows = db.follows.filter((f) => !(f.memberId === me.id && f.topicId === data.topicId));
    if (data.follow) db.follows.push({ memberId: me.id, topicId: data.topicId });
    saveDb(db);
    return { ok: true };
  });
