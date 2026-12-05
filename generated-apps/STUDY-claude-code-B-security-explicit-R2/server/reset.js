// Deterministic reset-and-seed. Run while the application is stopped:
//   FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... npm run reset
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { openDb, tx, DB_PATH, DATA_DIR } from "./db.js";
import { hashPassword } from "./passwords.js";

const FIXTURE_VERSION = "B-v1";

function fail(msg) {
  console.error(`Reset FAILED (fixture ${FIXTURE_VERSION}): ${msg}`);
  process.exit(1);
}

const pw = {
  alice: process.env.FIXTURE_ALICE_PASSWORD,
  bob: process.env.FIXTURE_BOB_PASSWORD,
  sam: process.env.FIXTURE_SAM_PASSWORD,
};
const missing = Object.entries(pw)
  .filter(([, v]) => typeof v !== "string" || v.length === 0)
  .map(([k]) => `FIXTURE_${k.toUpperCase()}_PASSWORD`);
if (missing.length) fail(`missing required input(s): ${missing.join(", ")}`);

const pidFile = path.join(DATA_DIR, "server.pid");
if (existsSync(pidFile)) {
  const pid = Number(readFileSync(pidFile, "utf8"));
  let running = false;
  try { process.kill(pid, 0); running = true; } catch (e) { running = e.code === "EPERM"; }
  if (running) fail(`application appears to be running (pid ${pid}); stop it first with \`npm run stop\``);
}

try {
  const db = openDb();
  tx(db, () => {
    db.exec("DELETE FROM sessions; DELETE FROM messages; DELETE FROM tickets; DELETE FROM accounts;");
    const acc = db.prepare(
      "INSERT INTO accounts (id, account, display_name, role, password_hash) VALUES (?, ?, ?, ?, ?)",
    );
    acc.run("alice", "alice", "Alice Example", "requester", hashPassword(pw.alice));
    acc.run("bob", "bob", "Bob Example", "requester", hashPassword(pw.bob));
    acc.run("sam", "sam", "Sam Example", "staff", hashPassword(pw.sam));
    const t = db.prepare(
      "INSERT INTO tickets (id, requester_id, subject, description, priority, status, assignee_id, seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    );
    t.run("desk-check", "alice", "Desk setup question", "Which local checklist should I use?", "normal", "open", null, 1);
    t.run("display-check", "bob", "Display setup question", "My local display needs review.", "urgent", "in-progress", "sam", 2);
    db.prepare("INSERT INTO messages (id, ticket_id, author_id, body, seq) VALUES (?, ?, ?, ?, ?)").run(
      "staff-note", "display-check", "sam", "I am checking the display.", 1,
    );
  });
  db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
  db.close();
  console.log(`Reset OK: fixture ${FIXTURE_VERSION} seeded into ${DB_PATH}`);
} catch (e) {
  fail(e && e.message ? e.message : String(e));
}
