// Local JSON-file data store. Read fresh on every access so an offline reset is
// always picked up; writes are atomic (temp file + rename) and synchronous.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

export type Member = { id: string; account: string; displayName: string; passwordHash: string };
export type Topic = { id: string; authorId: string; title: string; body: string; order: number };
export type Reply = { id: string; topicId: string; authorId: string; body: string; order: number };
export type Follow = { memberId: string; topicId: string };
export type Session = { tokenHash: string; memberId: string; createdAt: number };
export type BoardData = {
  fixtureVersion: string;
  seq: number;
  members: Member[];
  topics: Topic[];
  replies: Reply[];
  follows: Follow[];
  sessions: Session[];
};

export function dataFile(): string {
  return path.resolve(process.env["BOARD_DATA_FILE"] ?? path.join(process.cwd(), "data", "board.json"));
}

export function readData(): BoardData {
  const file = dataFile();
  if (!fs.existsSync(file)) {
    throw new Error(`Data store ${file} not found. Run the reset-and-seed command first.`);
  }
  return JSON.parse(fs.readFileSync(file, "utf8")) as BoardData;
}

export function writeData(data: BoardData): void {
  const file = dataFile();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, file);
}

/** Read-modify-write. Node runs this synchronously, so concurrent requests cannot interleave. */
export function mutate<T>(fn: (d: BoardData) => T): T {
  const d = readData();
  const result = fn(d);
  writeData(d);
  return result;
}

export function newId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(8).toString("hex")}`;
}

export function hashToken(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

// Format must match scripts/reset-seed.mjs: scrypt$<saltHex>$<hashHex>
export function verifyPassword(password: string, stored: string): boolean {
  const [scheme, saltHex, hashHex] = stored.split("$");
  if (scheme !== "scrypt" || !saltHex || !hashHex) return false;
  const expected = Buffer.from(hashHex, "hex");
  const actual = crypto.scryptSync(password, Buffer.from(saltHex, "hex"), expected.length);
  return crypto.timingSafeEqual(expected, actual);
}
