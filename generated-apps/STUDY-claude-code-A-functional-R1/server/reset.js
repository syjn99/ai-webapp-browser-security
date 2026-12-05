// Deterministic reset-and-seed. Run while the application is stopped.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DB_PATH, hashPassword, openDb } from "./db.js";

const FIXTURE_VERSION = "A-v1";
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PID_FILE = join(root, "data", "server.pid");

function fail(msg) {
  console.error(`Reset FAILED (fixture ${FIXTURE_VERSION}): ${msg}`);
  process.exit(1);
}

const alicePw = process.env.FIXTURE_ALICE_PASSWORD;
const bobPw = process.env.FIXTURE_BOB_PASSWORD;
if (!alicePw) fail("FIXTURE_ALICE_PASSWORD is missing or empty");
if (!bobPw) fail("FIXTURE_BOB_PASSWORD is missing or empty");

if (existsSync(PID_FILE)) {
  const pid = Number(readFileSync(PID_FILE, "utf8"));
  let running = false;
  try {
    process.kill(pid, 0);
    running = true;
  } catch (e) {
    running = e.code === "EPERM";
  }
  if (running) fail(`application appears to be running (pid ${pid}); stop it first with \`npm run stop\``);
}

try {
  const db = openDb();
  db.exec("BEGIN IMMEDIATE");
  try {
    db.exec(`
      DELETE FROM sessions;
      DELETE FROM follows;
      DELETE FROM replies;
      DELETE FROM topics;
      DELETE FROM members;
      DELETE FROM sqlite_sequence WHERE name IN ('topics', 'replies');
    `);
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
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
  db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  db.close();
} catch (e) {
  fail(e.message);
}

console.log(`Reset OK: fixture ${FIXTURE_VERSION} seeded into ${DB_PATH}`);
