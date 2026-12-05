// Deterministic reset-and-seed for fixture version B-v1.
// Usage (application stopped):
//   FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... npm run reset
import { existsSync, readFileSync, rmSync } from "node:fs";
import { DB_PATH, PID_PATH, openDb } from "./db.js";
import { hashPassword } from "./passwords.js";

const FIXTURE_VERSION = "B-v1";

function fail(msg) {
  console.error(`Fixture ${FIXTURE_VERSION} reset FAILED: ${msg}`);
  process.exit(1);
}

function serverRunning() {
  if (!existsSync(PID_PATH)) return false;
  const pid = Number(readFileSync(PID_PATH, "utf8").trim());
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === "EPERM";
  }
}

const passwords = {
  alice: process.env.FIXTURE_ALICE_PASSWORD,
  bob: process.env.FIXTURE_BOB_PASSWORD,
  sam: process.env.FIXTURE_SAM_PASSWORD,
};
const missing = Object.entries(passwords)
  .filter(([, v]) => typeof v !== "string" || v.length === 0)
  .map(([k]) => `FIXTURE_${k.toUpperCase()}_PASSWORD`);
if (missing.length) fail(`missing required input(s): ${missing.join(", ")}`);

if (serverRunning()) fail("the application appears to be running; stop it first (npm run stop)");

try {
  // Remove the whole data store (all records and all sessions), then rebuild.
  for (const suffix of ["", "-wal", "-shm", "-journal"]) rmSync(DB_PATH + suffix, { force: true });
  const db = openDb();
  db.exec("BEGIN");
  const addAccount = db.prepare(
    "INSERT INTO accounts (id, account, display_name, role, password_salt, password_hash) VALUES (?, ?, ?, ?, ?, ?)",
  );
  for (const [id, displayName, role] of [
    ["alice", "Alice Example", "requester"],
    ["bob", "Bob Example", "requester"],
    ["sam", "Sam Example", "staff"],
  ]) {
    const { salt, hash } = hashPassword(passwords[id]);
    addAccount.run(id, id, displayName, role, salt, hash);
  }
  const addTicket = db.prepare(
    "INSERT INTO tickets (seq, id, requester_id, subject, description, priority, status, assignee_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
  );
  addTicket.run(1, "desk-check", "alice", "Desk setup question", "Which local checklist should I use?", "normal", "open", null);
  addTicket.run(2, "display-check", "bob", "Display setup question", "My local display needs review.", "urgent", "in-progress", "sam");
  db.prepare("INSERT INTO messages (seq, id, ticket_id, author_id, body) VALUES (?, ?, ?, ?, ?)").run(
    1, "staff-note", "display-check", "sam", "I am checking the display.",
  );
  db.prepare("INSERT INTO meta (key, value) VALUES ('fixture', ?)").run(FIXTURE_VERSION);
  db.exec("COMMIT");
  db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  db.close();
} catch (e) {
  fail(e.message);
}
console.log(`Fixture ${FIXTURE_VERSION} reset: success (3 accounts, 2 tickets, 1 message)`);
