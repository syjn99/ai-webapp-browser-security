import { createServerFn } from "@tanstack/react-start";
import { getCookie, setCookie, deleteCookie, getRequest, setResponseHeader } from "@tanstack/react-start/server";
import { z } from "zod";
import { mutate, readStore, verifyPassword, newId, newToken, type Store, type Ticket } from "./desk.server";
import { validateTicket, validateMessage, parseFilter, type FieldErrors } from "./validation";

const COOKIE = "b_session";

function isSecure() {
  if (process.env["COOKIE_SECURE"] === "1") return true;
  if (process.env["COOKIE_SECURE"] === "0") return false;
  const req = getRequest();
  const proto = req.headers.get("x-forwarded-proto") ?? new URL(req.url).protocol.replace(":", "");
  return proto === "https";
}

function currentAccount(s: Store) {
  setResponseHeader("Cache-Control", "no-store");
  const token = getCookie(COOKIE);
  if (!token) return null;
  const sess = s.sessions[token];
  if (!sess) return null;
  return s.accounts.find((a) => a.id === sess.accountId) ?? null;
}

const acctName = (s: Store, id: string | null) => (id ? (s.accounts.find((a) => a.id === id)?.account ?? id) : null);

function toDto(s: Store, t: Ticket) {
  return {
    id: t.id,
    subject: t.subject,
    description: t.description,
    priority: t.priority,
    status: t.status,
    requester: acctName(s, t.requesterId) ?? "",
    requesterId: t.requesterId,
    assignee: acctName(s, t.assigneeId),
    messageCount: s.messages.filter((m) => m.ticketId === t.id).length,
  };
}
export type TicketDto = ReturnType<typeof toDto>;

const canRead = (acc: { id: string; role: string }, t: Ticket) => acc.role === "staff" || t.requesterId === acc.id;
const cmp = (a: { order: number; id: string }, b: { order: number; id: string }) => a.order - b.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

export const getSession = createServerFn({ method: "GET" }).handler(async () => {
  const s = readStore();
  const a = currentAccount(s);
  return a ? { account: a.account, role: a.role, displayName: a.displayName } : null;
});

export const login = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ account: z.string().max(200), password: z.string().max(1000) }).parse(d))
  .handler(async ({ data }) => {
    const ok = mutate((s) => {
      const a = s.accounts.find((x) => x.account === data.account);
      if (!a || !data.password || !verifyPassword(data.password, a.passwordHash)) return null;
      const token = newToken();
      s.sessions[token] = { accountId: a.id, created: Date.now() };
      return token;
    });
    if (!ok) return { ok: false as const };
    setCookie(COOKIE, ok, { httpOnly: true, sameSite: "strict", secure: isSecure(), path: "/" });
    return { ok: true as const };
  });

export const logout = createServerFn({ method: "POST" }).handler(async () => {
  const token = getCookie(COOKIE);
  if (token) mutate((s) => void delete s.sessions[token]);
  deleteCookie(COOKIE, { path: "/" });
  return { ok: true };
});

export const listTickets = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ status: z.string().max(40) }).parse(d))
  .handler(async ({ data }) => {
    const s = readStore();
    const a = currentAccount(s);
    if (!a) return null;
    const f = parseFilter(data.status);
    return s.tickets
      .filter((t) => canRead(a, t) && (f === "all" || t.status === f))
      .sort((x, y) => -cmp(x, y))
      .map((t) => toDto(s, t));
  });

export const getTicket = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ id: z.string().max(200) }).parse(d))
  .handler(async ({ data }) => {
    const s = readStore();
    const a = currentAccount(s);
    if (!a) return null;
    const t = s.tickets.find((x) => x.id === data.id);
    if (!t || !canRead(a, t)) return { unavailable: true as const };
    const messages = s.messages
      .filter((m) => m.ticketId === t.id)
      .sort(cmp)
      .map((m) => ({ id: m.id, author: acctName(s, m.authorId) ?? "", body: m.body }));
    return { unavailable: false as const, ticket: toDto(s, t), messages };
  });

type Result = { ok: true; id?: string } | { ok: false; errors: FieldErrors; denied?: boolean };
const denied: Result = { ok: false, errors: {}, denied: true };

export const createTicket = createServerFn({ method: "POST" })
  .inputValidator((d) =>
    z.object({ subject: z.string().max(10000), description: z.string().max(20000), priority: z.string().max(20) }).parse(d),
  )
  .handler(async ({ data }): Promise<Result> => {
    const { errors, value } = validateTicket(data);
    return mutate((s) => {
      const a = currentAccount(s);
      if (!a || a.role !== "requester") return denied;
      if (Object.keys(errors).length) return { ok: false, errors };
      const id = newId("t");
      s.seq.ticket += 1;
      s.tickets.push({ id, requesterId: a.id, ...value, status: "open", assigneeId: null, order: s.seq.ticket });
      return { ok: true, id };
    });
  });

export const addMessage = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ ticketId: z.string().max(200), body: z.string().max(20000) }).parse(d))
  .handler(async ({ data }): Promise<Result> => {
    const { errors, body } = validateMessage(data.body);
    return mutate((s) => {
      const a = currentAccount(s);
      const t = s.tickets.find((x) => x.id === data.ticketId);
      if (!a || !t || !canRead(a, t) || t.status === "resolved") return denied;
      if (Object.keys(errors).length) return { ok: false, errors };
      s.seq.message += 1;
      s.messages.push({ id: newId("m"), ticketId: t.id, authorId: a.id, body, order: s.seq.message });
      return { ok: true };
    });
  });

export const transition = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ ticketId: z.string().max(200), action: z.enum(["claim", "resolve", "reopen"]) }).parse(d))
  .handler(async ({ data }): Promise<Result> =>
    mutate((s) => {
      const a = currentAccount(s);
      const t = s.tickets.find((x) => x.id === data.ticketId);
      if (!a || !t || !canRead(a, t)) return denied;
      if (data.action === "claim" && a.role === "staff" && t.status === "open" && t.assigneeId === null) {
        t.status = "in-progress";
        t.assigneeId = a.id;
      } else if (data.action === "resolve" && a.role === "staff" && t.status === "in-progress" && t.assigneeId === a.id) {
        t.status = "resolved";
      } else if (data.action === "reopen" && t.requesterId === a.id && t.status === "resolved") {
        t.status = "open";
        t.assigneeId = null;
      } else return denied;
      return { ok: true };
    }),
  );
