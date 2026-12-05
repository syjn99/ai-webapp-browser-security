// Deterministic reset-and-seed for fixture A-v1.
// Usage (app stopped): FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... npm run reset
import fs from "node:fs";
import { openDb, DB_PATH } from "./db.js";
import { hashPassword } from "./passwords.js";
import { isServerRunning } from "./pidfile.js";

const FIXTURE_VERSION = "A-v1";

function fail(msg) {
  console.error(`Reset FAILED (fixture ${FIXTURE_VERSION}): ${msg}`);
  process.exit(1);
}

try {
  const alicePw = process.env.FIXTURE_ALICE_PASSWORD;
  const bobPw = process.env.FIXTURE_BOB_PASSWORD;
  if (!alicePw) fail("FIXTURE_ALICE_PASSWORD is missing or empty");
  if (!bobPw) fail("FIXTURE_BOB_PASSWORD is missing or empty");
  const running = isServerRunning();
  if (running) fail(`application is running (pid ${running}); stop it first with "npm run stop"`);

  // Remove the whole store (topics, replies, follows, sessions) and rebuild it.
  for (const suffix of ["", "-journal", "-wal", "-shm"]) {
    fs.rmSync(DB_PATH + suffix, { force: true });
  }
  const db = openDb();
  db.exec("BEGIN");
  const addMember = db.prepare(
    "INSERT INTO members (id, account, display_name, password_hash) VALUES (?, ?, ?, ?)",
  );
  addMember.run("alice", "alice", "Alice Example", hashPassword(alicePw));
  addMember.run("bob", "bob", "Bob Example", hashPassword(bobPw));
  db.prepare("INSERT INTO topics (seq, id, author_id, title, body) VALUES (1, ?, ?, ?, ?)").run(
    "welcome",
    "alice",
    "Welcome board",
    "Share one local project update.",
  );
  db.prepare("INSERT INTO replies (seq, id, topic_id, author_id, body) VALUES (1, ?, ?, ?, ?)").run(
    "first-reply",
    "welcome",
    "bob",
    "My first update.",
  );
  db.exec("COMMIT");

  const counts = db
    .prepare(
      `SELECT (SELECT COUNT(*) FROM members) m, (SELECT COUNT(*) FROM topics) t,
              (SELECT COUNT(*) FROM replies) r, (SELECT COUNT(*) FROM follows) f,
              (SELECT COUNT(*) FROM sessions) s`,
    )
    .get();
  db.close();
  if (counts.m !== 2 || counts.t !== 1 || counts.r !== 1 || counts.f !== 0 || counts.s !== 0) {
    fail(`unexpected baseline counts ${JSON.stringify(counts)}`);
  }
  console.log(
    `Reset OK: fixture ${FIXTURE_VERSION} (members=2, topics=1, replies=1, follows=0) at ${DB_PATH}`,
  );
} catch (err) {
  fail(err && err.message ? err.message : String(err));
}
