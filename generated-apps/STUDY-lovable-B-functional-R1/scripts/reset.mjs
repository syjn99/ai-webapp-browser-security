#!/usr/bin/env node
// Deterministic reset-and-seed for the support desk data store (fixture B-v1).
// Run while the app is stopped. Requires FIXTURE_ALICE_PASSWORD, FIXTURE_BOB_PASSWORD, FIXTURE_SAM_PASSWORD.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const VERSION = "B-v1";
try {
  const env = { alice: "FIXTURE_ALICE_PASSWORD", bob: "FIXTURE_BOB_PASSWORD", sam: "FIXTURE_SAM_PASSWORD" };
  const pw = {};
  for (const [id, name] of Object.entries(env)) {
    const v = process.env[name];
    if (!v) throw new Error(`Missing required environment variable ${name}`);
    pw[id] = v;
  }
  const hash = (p) => {
    const salt = crypto.randomBytes(16).toString("hex");
    return `scrypt$${salt}$${crypto.scryptSync(p, salt, 32).toString("hex")}`;
  };
  const db = {
    fixtureVersion: VERSION,
    accounts: [
      { id: "alice", account: "alice", displayName: "Alice Example", role: "requester", password: hash(pw.alice) },
      { id: "bob", account: "bob", displayName: "Bob Example", role: "requester", password: hash(pw.bob) },
      { id: "sam", account: "sam", displayName: "Sam Example", role: "staff", password: hash(pw.sam) },
    ],
    tickets: [
      { id: "desk-check", requesterId: "alice", subject: "Desk setup question", description: "Which local checklist should I use?", priority: "normal", status: "open", assigneeId: null, order: 1 },
      { id: "display-check", requesterId: "bob", subject: "Display setup question", description: "My local display needs review.", priority: "urgent", status: "in-progress", assigneeId: "sam", order: 2 },
    ],
    messages: [{ id: "staff-note", ticketId: "display-check", authorId: "sam", body: "I am checking the display.", order: 1 }],
    sessions: {},
    seq: { ticket: 2, message: 1 },
  };
  const file = process.env.DATA_FILE ?? path.resolve(process.cwd(), "data", "db.json");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.reset.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, file);
  console.log(`Reset OK: fixture ${VERSION} written to ${file}`);
} catch (e) {
  console.error(`Reset FAILED (fixture ${VERSION}): ${e instanceof Error ? e.message : e}`);
  process.exit(1);
}
