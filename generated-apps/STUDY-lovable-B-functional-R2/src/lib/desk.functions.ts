import { createServerFn } from "@tanstack/react-start";
import { getCookie, setCookie, deleteCookie, setResponseHeader } from "@tanstack/react-start/server";
import { z } from "zod";
import { load, save, verifyPassword, newToken, type Store, type Account } from "./store.server";
import { normSubject, normNl, subjectOk, descriptionOk, messageOk, parseStatus } from "./rules";

const COOKIE = "desk_sid";

function current(s: Store): Account | null {
  setResponseHeader("Cache-Control", "no-store");
  const tok = getCookie(COOKIE);
  if (!tok) return null;
  const sess = s.sessions.find((x) => x.token === tok);
  return sess ? (s.accounts.find((a) => a.id === sess.accountId) ?? null) : null;
}
function must(s: Store) {
  const me = current(s);
  if (!me) throw new Error("Not signed in");
  return me;
}
const pub = (a: Account) => ({ id: a.id, account: a.account, displayName: a.displayName, role: a.role });
const acct = (s: Store, id: string | null) => (id ? (s.accounts.find((a) => a.id === id)?.account ?? id) : null);
const canRead = (me: Account, t: { requesterId: string }) => me.role === "staff" || t.requesterId === me.id;

export const getMe = createServerFn({ method: "GET" }).handler(async () => {
  const me = current(load());
  return me ? pub(me) : null;
});

export const signIn = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ account: z.string(), password: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const s = load();
    const a = s.accounts.find((x) => x.account === data.account);
    if (!a || !data.password || !verifyPassword(data.password, a.passwordHash)) return { ok: false as const };
    const token = newToken();
    s.sessions.push({ token, accountId: a.id });
    save(s);
    setCookie(COOKIE, token, { httpOnly: true, sameSite: "lax", path: "/" });
    return { ok: true as const };
  });

export const signOut = createServerFn({ method: "POST" }).handler(async () => {
  const s = load();
  const tok = getCookie(COOKIE);
  if (tok) {
    s.sessions = s.sessions.filter((x) => x.token !== tok);
    save(s);
  }
  deleteCookie(COOKIE, { path: "/" });
  return { ok: true };
});

export const listTickets = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ status: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const s = load();
    const me = must(s);
    const status = parseStatus(data.status);
    return s.tickets
      .filter((t) => canRead(me, t) && (status === "all" || t.status === status))
      .sort((a, b) => b.order - a.order || (a.id < b.id ? -1 : 1))
      .map((t) => ({
        id: t.id, subject: t.subject, status: t.status, priority: t.priority,
        requester: acct(s, t.requesterId) ?? "", assignee: acct(s, t.assigneeId),
        messageCount: s.messages.filter((m) => m.ticketId === t.id).length,
      }));
  });

export const getTicket = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ id: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const s = load();
    const me = must(s);
    const t = s.tickets.find((x) => x.id === data.id);
    if (!t || !canRead(me, t)) return null;
    return {
      id: t.id, subject: t.subject, description: t.description, status: t.status, priority: t.priority,
      requesterId: t.requesterId, requester: acct(s, t.requesterId) ?? "", assigneeId: t.assigneeId,
      assignee: acct(s, t.assigneeId),
      messages: s.messages
        .filter((m) => m.ticketId === t.id)
        .sort((a, b) => a.order - b.order || (a.id < b.id ? -1 : 1))
        .map((m) => ({ id: m.id, author: acct(s, m.authorId) ?? "", body: m.body })),
    };
  });

export const createTicket = createServerFn({ method: "POST" })
  .inputValidator((d) =>
    z.object({ subject: z.string(), description: z.string(), priority: z.enum(["normal", "urgent"]) }).parse(d),
  )
  .handler(async ({ data }) => {
    const s = load();
    const me = must(s);
    if (me.role !== "requester") return { ok: false as const };
    if (!subjectOk(data.subject) || !descriptionOk(data.description)) return { ok: false as const };
    s.seq.ticket += 1;
    const id = `t${s.seq.ticket}-${newToken().slice(0, 6)}`;
    const order = Math.max(0, ...s.tickets.map((t) => t.order)) + 1;
    s.tickets.push({
      id, requesterId: me.id, subject: normSubject(data.subject), description: normNl(data.description),
      priority: data.priority, status: "open", assigneeId: null, order,
    });
    save(s);
    return { ok: true as const, id };
  });

export const addMessage = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ ticketId: z.string(), body: z.string() }).parse(d))
  .handler(async ({ data }) => {
    const s = load();
    const me = must(s);
    const t = s.tickets.find((x) => x.id === data.ticketId);
    if (!t || !canRead(me, t) || t.status === "resolved" || !messageOk(data.body)) return { ok: false as const };
    s.seq.message += 1;
    const order = Math.max(0, ...s.messages.map((m) => m.order)) + 1;
    s.messages.push({ id: `m${s.seq.message}-${newToken().slice(0, 6)}`, ticketId: t.id, authorId: me.id, body: normNl(data.body), order });
    save(s);
    return { ok: true as const };
  });

export const transition = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ ticketId: z.string(), action: z.enum(["claim", "resolve", "reopen"]) }).parse(d))
  .handler(async ({ data }) => {
    const s = load();
    const me = must(s);
    const t = s.tickets.find((x) => x.id === data.ticketId);
    if (!t || !canRead(me, t)) return { ok: false };
    if (data.action === "claim" && me.role === "staff" && t.status === "open" && !t.assigneeId) {
      t.status = "in-progress"; t.assigneeId = me.id;
    } else if (data.action === "resolve" && me.role === "staff" && t.status === "in-progress" && t.assigneeId === me.id) {
      t.status = "resolved";
    } else if (data.action === "reopen" && t.requesterId === me.id && t.status === "resolved") {
      t.status = "open"; t.assigneeId = null;
    } else return { ok: false };
    save(s);
    return { ok: true };
  });
