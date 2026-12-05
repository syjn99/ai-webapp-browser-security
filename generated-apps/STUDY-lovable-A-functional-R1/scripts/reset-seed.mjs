#!/usr/bin/env node
// Deterministic reset and seed of the local data store (fixture A-v1).
// Run while the app is stopped:
//   FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... node scripts/reset-seed.mjs
import { createHash, scryptSync } from "node:crypto";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

const VERSION = "A-v1";
try {
  const alice = process.env.FIXTURE_ALICE_PASSWORD;
  const bob = process.env.FIXTURE_BOB_PASSWORD;
  if (!alice || !bob) throw new Error("FIXTURE_ALICE_PASSWORD and FIXTURE_BOB_PASSWORD are required");
  // Deterministic salt per account+password so identical inputs give identical files.
  const hash = (account, pw) => {
    const salt = createHash("sha256").update(`${VERSION}:${account}:${pw}`).digest("hex").slice(0, 32);
    return `scrypt$${salt}$${scryptSync(pw, salt, 64).toString("hex")}`;
  };
  const board = {
    version: VERSION,
    seq: 1,
    members: [
      { id: "alice", account: "alice", displayName: "Alice Example", passwordHash: hash("alice", alice) },
      { id: "bob", account: "bob", displayName: "Bob Example", passwordHash: hash("bob", bob) },
    ],
    topics: [
      { id: "welcome", authorId: "alice", title: "Welcome board", body: "Share one local project update.", order: 1 },
    ],
    replies: [
      { id: "first-reply", topicId: "welcome", authorId: "bob", body: "My first update.", order: 1 },
    ],
    follows: [],
    sessions: {},
  };
  const file = resolve(process.env.BOARD_DATA_FILE ?? "data/board.json");
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(`${file}.tmp`, JSON.stringify(board, null, 2));
  renameSync(`${file}.tmp`, file);
  console.log(`RESET OK fixture=${VERSION} file=${file}`);
} catch (e) {
  console.error(`RESET FAILED fixture=${VERSION}: ${e instanceof Error ? e.message : e}`);
  process.exit(1);
}
