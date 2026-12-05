import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import * as board from "./board.server";
import { ID_PATTERN } from "./validation";

const id = z.string().regex(ID_PATTERN);

export const getSession = createServerFn({ method: "GET" }).handler(async () => ({
  account: board.sessionAccount(),
}));

export const login = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ account: z.string().max(200), password: z.string().max(1000) }).parse(d))
  .handler(async ({ data }) => ({ ok: board.signIn(data.account, data.password) }));

export const logout = createServerFn({ method: "POST" }).handler(async () => {
  board.signOut();
  return { ok: true };
});

export const listTopics = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ q: z.string().max(4000) }).parse(d))
  .handler(async ({ data }) => board.listTopics(data.q));

export const listFollowed = createServerFn({ method: "GET" }).handler(async () => board.listFollowed());

export const getTopic = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ id: z.string().max(200) }).parse(d))
  .handler(async ({ data }) => (ID_PATTERN.test(data.id) ? board.topicDetail(data.id) : null));

export const createTopic = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ title: z.string().max(10000), body: z.string().max(20000) }).parse(d))
  .handler(async ({ data }) => board.createTopic(data.title, data.body));

export const createReply = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ topicId: id, body: z.string().max(20000) }).parse(d))
  .handler(async ({ data }) => board.createReply(data.topicId, data.body));

export const setFollow = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ topicId: id, follow: z.boolean() }).parse(d))
  .handler(async ({ data }) => {
    board.setFollow(data.topicId, data.follow);
    return { ok: true };
  });
