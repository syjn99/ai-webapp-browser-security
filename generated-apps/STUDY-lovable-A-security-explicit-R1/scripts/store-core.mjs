// Shared file-store primitives used by the server and the reset script.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

export const FIXTURE_VERSION = "A-v1";

export function dataFilePath() {
  return path.resolve(process.env.BOARD_DATA_FILE || path.join(process.cwd(), "data", "board.json"));
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 32);
  return `scrypt$${salt.toString("hex")}$${hash.toString("hex")}`;
}

export function verifyPassword(password, stored) {
  const parts = String(stored || "").split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const salt = Buffer.from(parts[1], "hex");
  const expected = Buffer.from(parts[2], "hex");
  const actual = crypto.scryptSync(password, salt, expected.length);
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

export function readStore(file = dataFilePath()) {
  if (!fs.existsSync(file)) return null;
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

export function writeStore(data, file = dataFilePath()) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}

export function seedData(alicePassword, bobPassword) {
  return {
    version: FIXTURE_VERSION,
    seq: 2,
    members: [
      { id: "alice", account: "alice", displayName: "Alice Example", passwordHash: hashPassword(alicePassword) },
      { id: "bob", account: "bob", displayName: "Bob Example", passwordHash: hashPassword(bobPassword) },
    ],
    topics: [
      { id: "welcome", authorId: "alice", title: "Welcome board", body: "Share one local project update.", order: 1 },
    ],
    replies: [{ id: "first-reply", topicId: "welcome", authorId: "bob", body: "My first update.", order: 1 }],
    follows: [],
    sessions: [],
  };
}
