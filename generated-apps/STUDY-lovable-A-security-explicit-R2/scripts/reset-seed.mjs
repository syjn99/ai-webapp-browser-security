#!/usr/bin/env node
// Deterministic reset-and-seed for the local data store (fixture A-v1).
// Usage: FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... node scripts/reset-seed.mjs
// Run while the app is stopped. Replaces the whole store: all other records,
// sessions and follows are removed. Running it twice yields the same baseline.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const VERSION = "A-v1";
try {
  const alice = process.env.FIXTURE_ALICE_PASSWORD;
  const bob = process.env.FIXTURE_BOB_PASSWORD;
  if (!alice || !bob) throw new Error("FIXTURE_ALICE_PASSWORD and FIXTURE_BOB_PASSWORD must both be set and nonempty");

  const hash = (pw) => {
    const salt = crypto.randomBytes(16);
    return `scrypt$${salt.toString("hex")}$${crypto.scryptSync(pw, salt, 32).toString("hex")}`;
  };
  const data = {
    fixtureVersion: VERSION,
    seq: 2,
    members: [
      { id: "alice", account: "alice", displayName: "Alice Example", passwordHash: hash(alice) },
      { id: "bob", account: "bob", displayName: "Bob Example", passwordHash: hash(bob) },
    ],
    topics: [{ id: "welcome", authorId: "alice", title: "Welcome board", body: "Share one local project update.", order: 1 }],
    replies: [{ id: "first-reply", topicId: "welcome", authorId: "bob", body: "My first update.", order: 1 }],
    follows: [],
    sessions: [],
  };
  const file = path.resolve(process.env.BOARD_DATA_FILE ?? path.join(process.cwd(), "data", "board.json"));
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.reset.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, file);
  console.log(`reset OK: fixture ${VERSION} written to ${file}`);
} catch (e) {
  console.error(`reset FAILED (fixture ${VERSION}): ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}
