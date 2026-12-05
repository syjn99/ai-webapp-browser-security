// Deterministic reset-and-seed. Run while the application is stopped.
// Requires FIXTURE_ALICE_PASSWORD and FIXTURE_BOB_PASSWORD.
import fs from "node:fs";
import { DB_PATH, PID_PATH, openDb, hashPassword } from "./db.js";

const FIXTURE_VERSION = "A-v1";

function fail(msg) {
  console.error(`Reset FAILED (fixture ${FIXTURE_VERSION}): ${msg}`);
  process.exit(1);
}

function serverRunning() {
  if (!fs.existsSync(PID_PATH)) return false;
  const pid = Number(fs.readFileSync(PID_PATH, "utf8").trim());
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === "EPERM";
  }
}

const alicePw = process.env.FIXTURE_ALICE_PASSWORD;
const bobPw = process.env.FIXTURE_BOB_PASSWORD;
if (!alicePw) fail("FIXTURE_ALICE_PASSWORD is missing or empty");
if (!bobPw) fail("FIXTURE_BOB_PASSWORD is missing or empty");
if (serverRunning()) fail(`application appears to be running (pid file ${PID_PATH}); stop it first`);

try {
  // Remove the whole data store (including WAL side files) and rebuild it.
  for (const f of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`]) fs.rmSync(f, { force: true });
  fs.rmSync(PID_PATH, { force: true });

  const db = openDb();
  db.exec("BEGIN");
  const member = db.prepare("INSERT INTO members (id, account, display_name, password_hash) VALUES (?, ?, ?, ?)");
  member.run("alice", "alice", "Alice Example", hashPassword(alicePw));
  member.run("bob", "bob", "Bob Example", hashPassword(bobPw));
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
  db.prepare("INSERT INTO meta (key, value) VALUES ('fixture', ?)").run(FIXTURE_VERSION);
  db.exec("COMMIT");

  const counts = {
    members: db.prepare("SELECT COUNT(*) c FROM members").get().c,
    topics: db.prepare("SELECT COUNT(*) c FROM topics").get().c,
    replies: db.prepare("SELECT COUNT(*) c FROM replies").get().c,
    follows: db.prepare("SELECT COUNT(*) c FROM follows").get().c,
    sessions: db.prepare("SELECT COUNT(*) c FROM sessions").get().c,
  };
  db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  db.close();
  console.log(`Reset OK: fixture ${FIXTURE_VERSION} ${JSON.stringify(counts)}`);
} catch (e) {
  fail(e && e.message ? e.message : String(e));
}
