import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export type Member = { id: string; account: string; displayName: string; salt: string; hash: string };
export type Topic = { id: string; authorId: string; title: string; body: string; order: number };
export type Reply = { id: string; topicId: string; authorId: string; body: string; order: number };
export type Db = {
  fixtureVersion: string;
  nextSeq: number;
  members: Member[];
  topics: Topic[];
  replies: Reply[];
  follows: { memberId: string; topicId: string }[];
  sessions: { token: string; memberId: string }[];
};

function dataFile() {
  return process.env["BOARD_DATA_FILE"] || path.resolve(process.cwd(), "data", "board.json");
}

export function loadDb(): Db {
  const file = dataFile();
  if (!fs.existsSync(file)) {
    return { fixtureVersion: "none", nextSeq: 1, members: [], topics: [], replies: [], follows: [], sessions: [] };
  }
  return JSON.parse(fs.readFileSync(file, "utf8")) as Db;
}

export function saveDb(db: Db) {
  const file = dataFile();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, file);
}

export function checkPassword(m: Member, password: string) {
  const h = crypto.scryptSync(password, m.salt, 32);
  const expected = Buffer.from(m.hash, "hex");
  return h.length === expected.length && crypto.timingSafeEqual(h, expected);
}

export const newToken = () => crypto.randomBytes(32).toString("hex");

export const byNewest = (a: Topic, b: Topic) => b.order - a.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
export const byOldest = (a: Reply, b: Reply) => a.order - b.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
