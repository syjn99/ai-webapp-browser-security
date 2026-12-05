// Deterministic reset-and-seed. Run while the application is stopped.
// Requires FIXTURE_ALICE_PASSWORD, FIXTURE_BOB_PASSWORD, FIXTURE_SAM_PASSWORD.
import fs from "node:fs";
import { FIXTURE_VERSION, STORE_FILE, hashPassword, readRunningPid, saveStore } from "../server/store.js";

function fail(msg) {
  console.error(`Reset FAILED (fixture ${FIXTURE_VERSION}): ${msg}`);
  process.exit(1);
}

try {
  const pw = {
    alice: process.env.FIXTURE_ALICE_PASSWORD,
    bob: process.env.FIXTURE_BOB_PASSWORD,
    sam: process.env.FIXTURE_SAM_PASSWORD,
  };
  const missing = Object.entries(pw)
    .filter(([, v]) => typeof v !== "string" || v.length === 0)
    .map(([k]) => `FIXTURE_${k.toUpperCase()}_PASSWORD`);
  if (missing.length) fail(`missing required input(s): ${missing.join(", ")}`);

  const running = readRunningPid();
  if (running) fail(`application is running (pid ${running}); stop it first with \`npm run stop\``);

  const store = {
    fixtureVersion: FIXTURE_VERSION,
    accounts: [
      { id: "alice", account: "alice", displayName: "Alice Example", role: "requester" },
      { id: "bob", account: "bob", displayName: "Bob Example", role: "requester" },
      { id: "sam", account: "sam", displayName: "Sam Example", role: "staff" },
    ],
    credentials: [
      { accountId: "alice", passwordHash: hashPassword(pw.alice) },
      { accountId: "bob", passwordHash: hashPassword(pw.bob) },
      { accountId: "sam", passwordHash: hashPassword(pw.sam) },
    ],
    sessions: [],
    tickets: [
      {
        id: "desk-check",
        requesterId: "alice",
        subject: "Desk setup question",
        description: "Which local checklist should I use?",
        priority: "normal",
        status: "open",
        assigneeId: null,
        order: 1,
      },
      {
        id: "display-check",
        requesterId: "bob",
        subject: "Display setup question",
        description: "My local display needs review.",
        priority: "urgent",
        status: "in-progress",
        assigneeId: "sam",
        order: 2,
      },
    ],
    messages: [
      { id: "staff-note", ticketId: "display-check", authorId: "sam", body: "I am checking the display.", order: 1 },
    ],
    counters: { ticket: 2, message: 1 },
  };

  if (fs.existsSync(STORE_FILE)) fs.rmSync(STORE_FILE);
  saveStore(store);
  console.log(`Reset OK: fixture ${FIXTURE_VERSION} seeded into ${STORE_FILE}`);
} catch (err) {
  fail(err.message);
}
