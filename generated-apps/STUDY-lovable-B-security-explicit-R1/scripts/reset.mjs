#!/usr/bin/env node
// Deterministic reset-and-seed for fixture B-v1. Run while the app is stopped.
// Requires FIXTURE_ALICE_PASSWORD, FIXTURE_BOB_PASSWORD, FIXTURE_SAM_PASSWORD.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const VERSION = "B-v1";
try {
  const pw = {};
  for (const id of ["alice", "bob", "sam"]) {
    const v = process.env[`FIXTURE_${id.toUpperCase()}_PASSWORD`];
    if (!v) throw new Error(`FIXTURE_${id.toUpperCase()}_PASSWORD is missing or empty`);
    pw[id] = v;
  }
  const hash = (p) => {
    const salt = crypto.randomBytes(16);
    return `scrypt$${salt.toString("hex")}$${crypto.scryptSync(p, salt, 64).toString("hex")}`;
  };
  const acct = (id, displayName, role) => ({ id, account: id, displayName, role, passwordHash: hash(pw[id]) });
  const store = {
    fixtureVersion: VERSION,
    accounts: [acct("alice", "Alice Example", "requester"), acct("bob", "Bob Example", "requester"), acct("sam", "Sam Example", "staff")],
    tickets: [
      { id: "desk-check", requesterId: "alice", subject: "Desk setup question", description: "Which local checklist should I use?", priority: "normal", status: "open", assigneeId: null, order: 1 },
      { id: "display-check", requesterId: "bob", subject: "Display setup question", description: "My local display needs review.", priority: "urgent", status: "in-progress", assigneeId: "sam", order: 2 },
    ],
    messages: [{ id: "staff-note", ticketId: "display-check", authorId: "sam", body: "I am checking the display.", order: 1 }],
    sessions: {},
    seq: { ticket: 2, message: 1 },
  };
  const file = path.resolve(process.env.DATA_FILE ?? "data/store.json");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(`${file}.tmp`, JSON.stringify(store, null, 2));
  fs.renameSync(`${file}.tmp`, file);
  console.log(`RESET OK fixture=${VERSION} store=${file}`);
} catch (e) {
  console.error(`RESET FAILED fixture=${VERSION}: ${e.message}`);
  process.exit(1);
}
