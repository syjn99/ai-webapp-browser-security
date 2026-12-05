// Local JSON-file data store (single Node process). Path: DATA_FILE or ./data/store.json.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import type { Priority, Status } from "./validation";

export type Account = { id: string; account: string; displayName: string; role: "requester" | "staff"; passwordHash: string };
export type Ticket = { id: string; requesterId: string; subject: string; description: string; priority: Priority; status: Status; assigneeId: string | null; order: number };
export type Message = { id: string; ticketId: string; authorId: string; body: string; order: number };
export type Store = {
  fixtureVersion: string;
  accounts: Account[];
  tickets: Ticket[];
  messages: Message[];
  sessions: Record<string, { accountId: string; created: number }>;
  seq: { ticket: number; message: number };
};

const file = () => path.resolve(process.env["DATA_FILE"] ?? "data/store.json");

export function readStore(): Store {
  const f = file();
  if (!fs.existsSync(f)) throw new Error(`Data store missing at ${f}; run the reset command first`);
  return JSON.parse(fs.readFileSync(f, "utf8")) as Store;
}

// Synchronous read-modify-write: atomic within the single-threaded server process.
export function mutate<T>(fn: (s: Store) => T): T {
  const s = readStore();
  const result = fn(s);
  const f = file();
  const tmp = `${f}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(s, null, 2));
  fs.renameSync(tmp, f);
  return result;
}

export function verifyPassword(password: string, stored: string): boolean {
  const [scheme, salt, hash] = stored.split("$");
  if (scheme !== "scrypt" || !salt || !hash) return false;
  const want = Buffer.from(hash, "hex");
  const got = crypto.scryptSync(password, Buffer.from(salt, "hex"), want.length);
  return crypto.timingSafeEqual(want, got);
}

export const newId = (prefix: string) => `${prefix}-${crypto.randomBytes(8).toString("hex")}`;
export const newToken = () => crypto.randomBytes(32).toString("base64url");
