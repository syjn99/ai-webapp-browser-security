// Deterministic reset-and-seed for fixture version B-v1.
// Usage: FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... npm run reset
import fs from "node:fs";
import { openDb, transaction, PID_PATH, DB_PATH } from "./db.js";
import { hashPassword } from "./passwords.js";

const FIXTURE_VERSION = "B-v1";

function fail(message) {
  console.error(`Reset FAILED (fixture ${FIXTURE_VERSION}): ${message}`);
  process.exit(1);
}

function serverRunning() {
  if (!fs.existsSync(PID_PATH)) return false;
  const pid = Number(fs.readFileSync(PID_PATH, "utf8").trim());
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === "EPERM";
  }
}

try {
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

  const db = openDb();
  transaction(db, () => {
    db.exec("DELETE FROM sessions; DELETE FROM messages; DELETE FROM tickets; DELETE FROM accounts; DELETE FROM meta;");
    const insAccount = db.prepare(
      "INSERT INTO accounts (id, account, display_name, role, password_hash) VALUES (?, ?, ?, ?, ?)",
    );
    insAccount.run("alice", "alice", "Alice Example", "requester", hashPassword(passwords.alice));
    insAccount.run("bob", "bob", "Bob Example", "requester", hashPassword(passwords.bob));
    insAccount.run("sam", "sam", "Sam Example", "staff", hashPassword(passwords.sam));

    const insTicket = db.prepare(
      "INSERT INTO tickets (seq, id, requester_id, subject, description, priority, status, assignee_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    );
    insTicket.run(1, "desk-check", "alice", "Desk setup question", "Which local checklist should I use?", "normal", "open", null);
    insTicket.run(2, "display-check", "bob", "Display setup question", "My local display needs review.", "urgent", "in-progress", "sam");

    db.prepare("INSERT INTO messages (seq, id, ticket_id, author_id, body) VALUES (?, ?, ?, ?, ?)").run(
      1, "staff-note", "display-check", "sam", "I am checking the display.",
    );
    db.prepare("INSERT INTO meta (key, value) VALUES ('fixture_version', ?)").run(FIXTURE_VERSION);
  });
  db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  db.close();
  console.log(`Reset OK: fixture ${FIXTURE_VERSION} seeded into ${DB_PATH}`);
} catch (err) {
  fail(err && err.message ? err.message : String(err));
}
