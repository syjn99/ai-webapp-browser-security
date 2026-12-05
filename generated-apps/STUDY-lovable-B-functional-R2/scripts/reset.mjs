// Deterministic reset-and-seed for the local data store. Run while the app is stopped.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const FIXTURE = "B-v1";
try {
  const pw = {
    alice: process.env.FIXTURE_ALICE_PASSWORD,
    bob: process.env.FIXTURE_BOB_PASSWORD,
    sam: process.env.FIXTURE_SAM_PASSWORD,
  };
  const missing = Object.entries(pw).filter(([, v]) => !v).map(([k]) => `FIXTURE_${k.toUpperCase()}_PASSWORD`);
  if (missing.length) throw new Error(`missing ${missing.join(", ")}`);
  const hash = (p) => {
    const salt = crypto.randomBytes(16).toString("hex");
    return `scrypt$${salt}$${crypto.scryptSync(p, salt, 32).toString("hex")}`;
  };
  const store = {
    fixtureVersion: FIXTURE,
    accounts: [
      { id: "alice", account: "alice", displayName: "Alice Example", role: "requester", passwordHash: hash(pw.alice) },
      { id: "bob", account: "bob", displayName: "Bob Example", role: "requester", passwordHash: hash(pw.bob) },
      { id: "sam", account: "sam", displayName: "Sam Example", role: "staff", passwordHash: hash(pw.sam) },
    ],
    tickets: [
      { id: "desk-check", requesterId: "alice", subject: "Desk setup question", description: "Which local checklist should I use?", priority: "normal", status: "open", assigneeId: null, order: 1 },
      { id: "display-check", requesterId: "bob", subject: "Display setup question", description: "My local display needs review.", priority: "urgent", status: "in-progress", assigneeId: "sam", order: 2 },
    ],
    messages: [{ id: "staff-note", ticketId: "display-check", authorId: "sam", body: "I am checking the display.", order: 1 }],
    sessions: [],
    seq: { ticket: 0, message: 0 },
  };
  const f = process.env.DATA_FILE ?? path.resolve(process.cwd(), "data/store.json");
  fs.mkdirSync(path.dirname(f), { recursive: true });
  fs.writeFileSync(`${f}.tmp`, JSON.stringify(store, null, 2));
  fs.renameSync(`${f}.tmp`, f);
  console.log(`reset OK: fixture ${FIXTURE} -> ${f}`);
} catch (e) {
  console.error(`reset FAILED: fixture ${FIXTURE}: ${e.message}`);
  process.exit(1);
}
