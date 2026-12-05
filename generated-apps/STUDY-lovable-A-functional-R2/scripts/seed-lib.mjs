// Shared by the reset command. Plain Node, no dependencies.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const FIXTURE_VERSION = "A-v1";

export function dataFile() {
  return process.env.BOARD_DATA_FILE || path.resolve(process.cwd(), "data", "board.json");
}

export function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 32).toString("hex");
}

export function buildSeed(alicePassword, bobPassword) {
  const member = (id, displayName, password) => {
    const salt = `${FIXTURE_VERSION}:${id}`;
    return { id, account: id, displayName, salt, hash: hashPassword(password, salt) };
  };
  return {
    fixtureVersion: FIXTURE_VERSION,
    nextSeq: 2,
    members: [member("alice", "Alice Example", alicePassword), member("bob", "Bob Example", bobPassword)],
    topics: [
      { id: "welcome", authorId: "alice", title: "Welcome board", body: "Share one local project update.", order: 1 },
    ],
    replies: [{ id: "first-reply", topicId: "welcome", authorId: "bob", body: "My first update.", order: 1 }],
    follows: [],
    sessions: [],
  };
}

export function writeAtomic(file, db) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, file);
}
