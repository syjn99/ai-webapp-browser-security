import { randomBytes, randomUUID, scryptSync, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

export type Member = { id: string; account: string; displayName: string; passwordHash: string };
export type Topic = { id: string; authorId: string; title: string; body: string; order: number };
export type Reply = { id: string; topicId: string; authorId: string; body: string; order: number };
export type Board = {
  version: string;
  seq: number;
  members: Member[];
  topics: Topic[];
  replies: Reply[];
  follows: { memberId: string; topicId: string }[];
  sessions: Record<string, string>;
};

function dataFile(): string {
  return resolve(process.env["BOARD_DATA_FILE"] ?? "data/board.json");
}

export function load(): Board {
  const f = dataFile();
  if (!existsSync(f)) {
    return { version: "A-v1", seq: 0, members: [], topics: [], replies: [], follows: [], sessions: {} };
  }
  return JSON.parse(readFileSync(f, "utf8")) as Board;
}

export function save(b: Board): void {
  const f = dataFile();
  mkdirSync(dirname(f), { recursive: true });
  const tmp = `${f}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(b, null, 2));
  renameSync(tmp, f);
}

export function checkPassword(hash: string, password: string): boolean {
  const [kind, salt, hex] = hash.split("$");
  if (kind !== "scrypt" || !salt || !hex) return false;
  const expected = Buffer.from(hex, "hex");
  const actual = scryptSync(password, salt, expected.length);
  return timingSafeEqual(expected, actual);
}

export function newToken(): string {
  return randomBytes(32).toString("hex");
}

export function newId(): string {
  return randomUUID();
}

const byOrderDesc = (a: Topic, b: Topic) => b.order - a.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
const byOrderAsc = (a: Reply, b: Reply) => a.order - b.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

export function accountOf(b: Board, memberId: string): string {
  return b.members.find((m) => m.id === memberId)?.account ?? memberId;
}

export function topicRows(b: Board, topics: Topic[]) {
  return [...topics].sort(byOrderDesc).map((t) => ({
    id: t.id,
    title: t.title,
    author: accountOf(b, t.authorId),
    replyCount: b.replies.filter((r) => r.topicId === t.id).length,
  }));
}

export function sortedReplies(b: Board, topicId: string) {
  return b.replies
    .filter((r) => r.topicId === topicId)
    .sort(byOrderAsc)
    .map((r) => ({ id: r.id, author: accountOf(b, r.authorId), body: r.body }));
}
