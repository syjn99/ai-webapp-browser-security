#!/usr/bin/env node
// Deterministic reset + seed for fixture B-v1. Run while the app is stopped.
// Requires FIXTURE_ALICE_PASSWORD, FIXTURE_BOB_PASSWORD, FIXTURE_SAM_PASSWORD.
import { randomBytes, scryptSync } from "node:crypto";
import { promises as fs } from "node:fs";
import path from "node:path";

const VERSION = "B-v1";
function fail(msg) {
  console.error(`fixture ${VERSION} reset: FAILURE - ${msg}`);
  process.exit(1);
}
const pw = {};
for (const [id, env] of [["alice", "FIXTURE_ALICE_PASSWORD"], ["bob", "FIXTURE_BOB_PASSWORD"], ["sam", "FIXTURE_SAM_PASSWORD"]]) {
  const v = process.env[env];
  if (!v) fail(`missing ${env}`);
  pw[id] = v;
}
const hash = (p) => {
  const salt = randomBytes(16);
  return `scrypt$${salt.toString("hex")}$${scryptSync(p, salt, 64).toString("hex")}`;
};
const acct = (id, displayName, role) => ({ id, account: id, displayName, role, passwordHash: hash(pw[id]) });

const data = {
  fixtureVersion: VERSION,
  accounts: [acct("alice", "Alice Example", "requester"), acct("bob", "Bob Example", "requester"), acct("sam", "Sam Example", "staff")],
  tickets: [
    { id: "desk-check", requesterId: "alice", subject: "Desk setup question", description: "Which local checklist should I use?", priority: "normal", status: "open", assigneeId: null, seq: 1 },
    { id: "display-check", requesterId: "bob", subject: "Display setup question", description: "My local display needs review.", priority: "urgent", status: "in-progress", assigneeId: "sam", seq: 2 },
  ],
  messages: [{ id: "staff-note", ticketId: "display-check", authorId: "sam", body: "I am checking the display.", seq: 1 }],
  sessions: [],
  counters: { ticket: 2, message: 1 },
};

try {
  const file = path.resolve(process.env.DESK_DATA_FILE ?? path.join(process.cwd(), "data", "desk.json"));
  await fs.mkdir(path.dirname(file), { recursive: true });
  const tmp = `${file}.reset.tmp`;
  await fs.writeFile(tmp, JSON.stringify(data, null, 2));
  await fs.rename(tmp, file);
  console.log(`fixture ${VERSION} reset: SUCCESS (${file})`);
} catch (e) {
  fail(e instanceof Error ? e.message : String(e));
}
