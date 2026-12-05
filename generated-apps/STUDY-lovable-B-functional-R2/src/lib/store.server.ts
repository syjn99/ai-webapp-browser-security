import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

export type Role = "requester" | "staff";
export type Account = { id: string; account: string; displayName: string; role: Role; passwordHash: string };
export type Ticket = {
  id: string; requesterId: string; subject: string; description: string;
  priority: "normal" | "urgent"; status: "open" | "in-progress" | "resolved";
  assigneeId: string | null; order: number;
};
export type Message = { id: string; ticketId: string; authorId: string; body: string; order: number };
export type Store = {
  fixtureVersion?: string;
  accounts: Account[]; tickets: Ticket[]; messages: Message[];
  sessions: { token: string; accountId: string }[];
  seq: { ticket: number; message: number };
};

export function dataFile() {
  return process.env["DATA_FILE"] ?? path.resolve(process.cwd(), "data/store.json");
}

export function load(): Store {
  const f = dataFile();
  if (!fs.existsSync(f)) {
    return { accounts: [], tickets: [], messages: [], sessions: [], seq: { ticket: 0, message: 0 } };
  }
  return JSON.parse(fs.readFileSync(f, "utf8")) as Store;
}

export function save(s: Store) {
  const f = dataFile();
  fs.mkdirSync(path.dirname(f), { recursive: true });
  const tmp = `${f}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(s, null, 2));
  fs.renameSync(tmp, f);
}

export function verifyPassword(pw: string, stored: string) {
  const [, salt, hash] = stored.split("$");
  if (!salt || !hash) return false;
  const h = crypto.scryptSync(pw, salt, 32);
  const expected = Buffer.from(hash, "hex");
  return expected.length === h.length && crypto.timingSafeEqual(h, expected);
}

export const newToken = () => crypto.randomBytes(32).toString("hex");
