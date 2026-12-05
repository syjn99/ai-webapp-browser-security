import { createServerFn } from "@tanstack/react-start";
import { deleteCookie, getCookie, setCookie, setResponseHeader } from "@tanstack/react-start/server";
import { z } from "zod";
import * as store from "./store.server";

const SESSION = "desk_session";

function currentMe() {
  setResponseHeader("Cache-Control", "no-store");
  const token = getCookie(SESSION);
  return token ? store.accountForToken(token) : null;
}
function requireMe() {
  const me = currentMe();
  if (!me) throw new Error("Not signed in");
  return me;
}

export const getMe = createServerFn({ method: "GET" }).handler(async () => currentMe());

export const login = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ account: z.string(), password: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const token = store.signIn(data.account, data.password);
    if (!token) return { ok: false as const };
    setCookie(SESSION, token, { httpOnly: true, sameSite: "lax", path: "/" });
    return { ok: true as const };
  });

export const logout = createServerFn({ method: "POST" }).handler(async () => {
  const token = getCookie(SESSION);
  if (token) store.signOut(token);
  deleteCookie(SESSION, { path: "/" });
  return { ok: true };
});

export const listTickets = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ status: z.string() }).parse(d))
  .handler(async ({ data }) => store.listTickets(requireMe(), data.status));

export const getTicket = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ id: z.string() }).parse(d))
  .handler(async ({ data }) => store.getTicket(requireMe(), data.id));

export const createTicket = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ subject: z.string(), description: z.string(), priority: z.string() }).parse(d))
  .handler(async ({ data }) => store.createTicket(requireMe(), data));

export const transitionTicket = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ id: z.string(), action: z.enum(["claim", "resolve", "reopen"]) }).parse(d))
  .handler(async ({ data }) => ({ ok: store.transition(requireMe(), data.id, data.action) }));

export const addMessage = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ id: z.string(), body: z.string() }).parse(d))
  .handler(async ({ data }) => store.addMessage(requireMe(), data.id, data.body));
