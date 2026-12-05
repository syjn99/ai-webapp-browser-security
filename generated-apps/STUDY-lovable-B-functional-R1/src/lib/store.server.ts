// Local JSON-file data store (default ./data/db.json, override with DATA_FILE).
// Created and reset by scripts/reset.mjs; the app never seeds it itself.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { MESSAGE_MAX, checkBody, checkTicket, type Priority, type Status, type TicketErrors, type TicketInput } from "./validation";

export type Role = "requester" | "staff";
type AccountRow = { id: string; account: string; displayName: string; role: Role; password: string };
type TicketRow = {
  id: string; requesterId: string; subject: string; description: string; priority: Priority;
  status: Status; assigneeId: string | null; order: number;
};
type MessageRow = { id: string; ticketId: string; authorId: string; body: string; order: number };
type Db = {
  fixtureVersion: string; accounts: AccountRow[]; tickets: TicketRow[]; messages: MessageRow[];
  sessions: Record<string, string>; seq: { ticket: number; message: number };
};

export type Me = { id: string; account: string; displayName: string; role: Role };
export type TicketDto = {
  id: string; subject: string; description: string; priority: Priority; status: Status;
  requester: string; assignee: string | null; messageCount: number;
};
export type MessageDto = { id: string; author: string; body: string };
export type Can = { claim: boolean; resolve: boolean; reopen: boolean; message: boolean };

function dataFile() {
  return process.env["DATA_FILE"] ?? path.resolve(process.cwd(), "data", "db.json");
}
function load(): Db {
  const f = dataFile();
  if (!fs.existsSync(f)) throw new Error(`Data store not found at ${f}. Run the reset command first.`);
  return JSON.parse(fs.readFileSync(f, "utf8")) as Db;
}
function save(db: Db) {
  const f = dataFile();
  const tmp = `${f}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, f);
}
function verifyPassword(pw: string, stored: string) {
  const [scheme, salt, hex] = stored.split("$");
  if (scheme !== "scrypt" || !salt || !hex) return false;
  const expected = Buffer.from(hex, "hex");
  const actual = crypto.scryptSync(pw, salt, expected.length);
  return crypto.timingSafeEqual(actual, expected);
}
const toMe = (a: AccountRow): Me => ({ id: a.id, account: a.account, displayName: a.displayName, role: a.role });
const byOrderThenId = <T extends { order: number; id: string }>(a: T, b: T) =>
  a.order - b.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

export function signIn(account: string, password: string): string | null {
  const db = load();
  const row = db.accounts.find((a) => a.account === account);
  if (!row || !password || !verifyPassword(password, row.password)) return null;
  const token = crypto.randomBytes(32).toString("hex");
  db.sessions[token] = row.id;
  save(db);
  return token;
}
export function signOut(token: string) {
  const db = load();
  if (db.sessions[token]) {
    delete db.sessions[token];
    save(db);
  }
}
export function accountForToken(token: string): Me | null {
  const db = load();
  const id = db.sessions[token];
  const row = id ? db.accounts.find((a) => a.id === id) : undefined;
  return row ? toMe(row) : null;
}

const canRead = (me: Me, t: TicketRow) => me.role === "staff" || t.requesterId === me.id;
function toDto(db: Db, t: TicketRow): TicketDto {
  const acct = (id: string | null) => (id ? db.accounts.find((a) => a.id === id)?.account ?? id : null);
  return {
    id: t.id, subject: t.subject, description: t.description, priority: t.priority, status: t.status,
    requester: acct(t.requesterId) ?? t.requesterId, assignee: acct(t.assigneeId),
    messageCount: db.messages.filter((m) => m.ticketId === t.id).length,
  };
}
export function canDo(me: Me, t: { requesterId: string; status: Status; assigneeId: string | null }): Can {
  const staff = me.role === "staff";
  const owner = me.role === "requester" && t.requesterId === me.id;
  return {
    claim: staff && t.status === "open" && t.assigneeId === null,
    resolve: staff && t.status === "in-progress" && t.assigneeId === me.id,
    reopen: owner && t.status === "resolved",
    message: (staff || owner) && t.status !== "resolved",
  };
}

export function listTickets(me: Me, status: string): TicketDto[] {
  const db = load();
  return db.tickets
    .filter((t) => canRead(me, t) && (status === "all" || t.status === status))
    .sort((a, b) => -byOrderThenId(a, b))
    .map((t) => toDto(db, t));
}

export function getTicket(me: Me, id: string): { ticket: TicketDto; messages: MessageDto[]; can: Can } | null {
  const db = load();
  const t = db.tickets.find((x) => x.id === id);
  if (!t || !canRead(me, t)) return null;
  const messages = db.messages
    .filter((m) => m.ticketId === id)
    .sort(byOrderThenId)
    .map((m) => ({ id: m.id, author: db.accounts.find((a) => a.id === m.authorId)?.account ?? m.authorId, body: m.body }));
  return { ticket: toDto(db, t), messages, can: canDo(me, t) };
}

export function createTicket(me: Me, input: TicketInput): { ok: true; id: string } | { ok: false; errors: TicketErrors } {
  if (me.role !== "requester") return { ok: false, errors: {} };
  const checked = checkTicket(input);
  if (!checked.ok) return checked;
  const db = load();
  db.seq.ticket += 1;
  const id = `t-${crypto.randomUUID()}`;
  db.tickets.push({ id, requesterId: me.id, ...checked.value, status: "open", assigneeId: null, order: db.seq.ticket });
  save(db);
  return { ok: true, id };
}

export function transition(me: Me, id: string, action: "claim" | "resolve" | "reopen"): boolean {
  const db = load();
  const t = db.tickets.find((x) => x.id === id);
  if (!t || !canRead(me, t) || !canDo(me, t)[action]) return false;
  if (action === "claim") { t.status = "in-progress"; t.assigneeId = me.id; }
  if (action === "resolve") t.status = "resolved";
  if (action === "reopen") { t.status = "open"; t.assigneeId = null; }
  save(db);
  return true;
}

export function addMessage(me: Me, id: string, raw: string): { ok: boolean; error?: string } {
  const body = checkBody(raw, MESSAGE_MAX, "Message");
  if (body.error) return { ok: false, error: body.error };
  const db = load();
  const t = db.tickets.find((x) => x.id === id);
  if (!t || !canRead(me, t) || !canDo(me, t).message) return { ok: false };
  db.seq.message += 1;
  db.messages.push({ id: `m-${crypto.randomUUID()}`, ticketId: id, authorId: me.id, body: body.value, order: db.seq.message });
  save(db);
  return { ok: true };
}
