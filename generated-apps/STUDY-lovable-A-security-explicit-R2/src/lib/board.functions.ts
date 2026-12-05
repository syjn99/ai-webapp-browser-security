import { createServerFn } from "@tanstack/react-start";
import { setResponseHeader } from "@tanstack/react-start/server";
import { z } from "zod";
import {
  currentMemberId, requireMember, signIn, signOut, searchTopics, followedTopics,
  topicDetail, insertTopic, insertReply, setFollow,
} from "./board.server";
import { readData } from "./store.server";
import { validateTitle, validateBody, TOPIC_BODY_MAX, REPLY_BODY_MAX, normalizeQuery, type FieldErrors } from "./validation";

const noStore = () => setResponseHeader("Cache-Control", "no-store");

export const getSession = createServerFn({ method: "GET" }).handler(async () => {
  noStore();
  const id = currentMemberId();
  if (!id) return { account: null as string | null };
  return { account: readData().members.find((m) => m.id === id)?.account ?? null };
});

export const login = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ account: z.string().max(200), password: z.string().max(1000) }).parse(d))
  .handler(async ({ data }) => {
    const account = signIn(data.account, data.password);
    return account ? { ok: true as const, account } : { ok: false as const };
  });

export const logout = createServerFn({ method: "POST" }).handler(async () => {
  signOut();
  return { ok: true };
});

export const listTopics = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ q: z.string().max(2000) }).parse(d))
  .handler(async ({ data }) => {
    noStore();
    requireMember();
    return searchTopics(normalizeQuery(data.q));
  });

export const listFollowed = createServerFn({ method: "GET" }).handler(async () => {
  noStore();
  return followedTopics(requireMember());
});

export const getTopic = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ id: z.string().max(200) }).parse(d))
  .handler(async ({ data }) => {
    noStore();
    return topicDetail(data.id, requireMember());
  });

export const createTopic = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ title: z.string().max(10000), body: z.string().max(20000) }).parse(d))
  .handler(async ({ data }) => {
    const member = requireMember();
    const t = validateTitle(data.title);
    const b = validateBody(data.body, TOPIC_BODY_MAX);
    const errors: FieldErrors = {};
    if (t.error) errors.title = t.error;
    if (b.error) errors.body = b.error;
    if (t.error || b.error) return { ok: false as const, errors };
    return { ok: true as const, id: insertTopic(member, t.value, b.value) };
  });

export const createReply = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ topicId: z.string().max(200), body: z.string().max(20000) }).parse(d))
  .handler(async ({ data }) => {
    const member = requireMember();
    const b = validateBody(data.body, REPLY_BODY_MAX);
    if (b.error) return { ok: false as const, error: b.error };
    return { ok: insertReply(member, data.topicId, b.value) };
  });

export const toggleFollow = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ topicId: z.string().max(200), follow: z.boolean() }).parse(d))
  .handler(async ({ data }) => {
    setFollow(requireMember(), data.topicId, data.follow);
    return { ok: true };
  });
