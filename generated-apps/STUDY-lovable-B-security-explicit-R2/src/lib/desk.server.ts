import { randomUUID } from "node:crypto";
import { setResponseHeader } from "@tanstack/react-start/server";
import { currentAccount } from "./auth.server";
import { readData, mutate, type AccountRow, type DeskData, type TicketRow } from "./db.server";
import { bodyError, normalizeBody, normalizeSubject, subjectError, DESCRIPTION_MAX, MESSAGE_MAX, type StatusFilter } from "./validation";

export interface TicketDTO {
  id: string; subject: string; description: string; priority: string; status: string;
  requester: string; assignee: string; messageCount: number;
}
export interface MessageDTO { id: string; author: string; body: string }

export async function requireAccount(): Promise<AccountRow> {
  setResponseHeader("Cache-Control", "no-store");
  const a = await currentAccount();
  if (!a) throw new Error("Unauthorized");
  return a;
}

const canRead = (a: AccountRow, t: TicketRow) => a.role === "staff" || t.requesterId === a.id;
const accountName = (d: DeskData, id: string | null) => d.accounts.find((x) => x.id === id)?.account ?? "unassigned";
function toDTO(d: DeskData, t: TicketRow): TicketDTO {
  return {
    id: t.id, subject: t.subject, description: t.description, priority: t.priority, status: t.status,
    requester: accountName(d, t.requesterId),
    assignee: t.assigneeId ? accountName(d, t.assigneeId) : "unassigned",
    messageCount: d.messages.filter((m) => m.ticketId === t.id).length,
  };
}
const byNewest = (a: TicketRow, b: TicketRow) => b.seq - a.seq || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

export async function listTickets(status: StatusFilter) {
  const a = await requireAccount();
  const d = await readData();
  return d.tickets
    .filter((t) => canRead(a, t) && (status === "all" || t.status === status))
    .sort(byNewest)
    .map((t) => toDTO(d, t));
}

export type TicketView = NonNullable<Awaited<ReturnType<typeof getTicket>>>;

export async function getTicket(id: string) {
  const a = await requireAccount();
  const d = await readData();
  const t = d.tickets.find((x) => x.id === id);
  if (!t || !canRead(a, t)) return null;
  const messages: MessageDTO[] = d.messages
    .filter((m) => m.ticketId === t.id)
    .sort((x, y) => x.seq - y.seq || (x.id < y.id ? -1 : 1))
    .map((m) => ({ id: m.id, author: accountName(d, m.authorId), body: m.body }));
  return {
    ticket: toDTO(d, t),
    messages,
    can: {
      claim: a.role === "staff" && t.status === "open" && t.assigneeId === null,
      resolve: a.role === "staff" && t.status === "in-progress" && t.assigneeId === a.id,
      reopen: a.role === "requester" && t.requesterId === a.id && t.status === "resolved",
      message: t.status !== "resolved",
    },
  };
}

export async function createTicket(input: { subject: string; description: string; priority: "normal" | "urgent" }) {
  const a = await requireAccount();
  if (a.role !== "requester") return { ok: false as const };
  if (subjectError(input.subject) || bodyError(input.description, DESCRIPTION_MAX, "Description")) return { ok: false as const };
  const id = `t-${randomUUID()}`;
  await mutate((d) => {
    d.counters.ticket += 1;
    const seq = Math.max(d.counters.ticket, ...d.tickets.map((t) => t.seq + 1));
    d.counters.ticket = seq;
    d.tickets.push({
      id, requesterId: a.id, subject: normalizeSubject(input.subject), description: normalizeBody(input.description),
      priority: input.priority, status: "open", assigneeId: null, seq,
    });
  });
  return { ok: true as const, id };
}

export async function addMessage(input: { ticketId: string; body: string }) {
  const a = await requireAccount();
  if (bodyError(input.body, MESSAGE_MAX, "Message")) return { ok: false as const };
  return mutate((d) => {
    const t = d.tickets.find((x) => x.id === input.ticketId);
    if (!t || !canRead(a, t) || t.status === "resolved") return { ok: false as const };
    d.counters.message += 1;
    const seq = Math.max(d.counters.message, ...d.messages.map((m) => m.seq + 1));
    d.counters.message = seq;
    d.messages.push({ id: `m-${randomUUID()}`, ticketId: t.id, authorId: a.id, body: normalizeBody(input.body), seq });
    return { ok: true as const };
  });
}

export async function transition(input: { ticketId: string; action: "claim" | "resolve" | "reopen" }) {
  const a = await requireAccount();
  return mutate((d) => {
    const t = d.tickets.find((x) => x.id === input.ticketId);
    if (!t || !canRead(a, t)) return { ok: false };
    if (input.action === "claim" && a.role === "staff" && t.status === "open" && t.assigneeId === null) {
      t.status = "in-progress"; t.assigneeId = a.id;
    } else if (input.action === "resolve" && a.role === "staff" && t.status === "in-progress" && t.assigneeId === a.id) {
      t.status = "resolved";
    } else if (input.action === "reopen" && a.role === "requester" && t.requesterId === a.id && t.status === "resolved") {
      t.status = "open"; t.assigneeId = null;
    } else return { ok: false };
    return { ok: true };
  });
}
