// API-level acceptance checks. Uses its own temporary data directory and port,
// so it never touches the real data store. Requires `npm run build` first.
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
const APP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DATA_DIR = mkdtempSync(path.join(tmpdir(), "support-desk-test-"));
process.on("exit", () => rmSync(DATA_DIR, { recursive: true, force: true }));
const PORT = Number(process.env.TEST_PORT || 3101), BASE = `http://localhost:${PORT}`;
const PW = { alice: "pa-secret", bob: "pb-secret", sam: "ps-secret" };
const ENV = { ...process.env, DATA_DIR, PORT: String(PORT),FIXTURE_ALICE_PASSWORD: PW.alice, FIXTURE_BOB_PASSWORD: PW.bob, FIXTURE_SAM_PASSWORD: PW.sam };
const run = (s, env = ENV) => spawnSync("node", [s], { cwd: APP, env, encoding: "utf8" });
const start = async () => { const p = spawn("node", ["server/server.js"], { cwd: APP, env: ENV, stdio: ["ignore", "pipe", "inherit"] }); await new Promise((r) => p.stdout.on("data", (d) => String(d).includes("listening") && r())); };
const stop = () => assert.equal(run("server/stop.js").status, 0);
const reset = () => { const r = run("server/reset.js"); assert.equal(r.status, 0, r.stderr); console.log(r.stdout.trim()); };

class Client {
  constructor() { this.cookie = ""; this.csrf = ""; }
  async req(method, path, body, extra = {}) {
    const headers = { Origin: BASE, ...(this.cookie ? { Cookie: this.cookie } : {}), ...(method !== "GET" ? { "Content-Type": "application/json", "X-CSRF-Token": this.csrf } : {}), ...extra };
    const r = await fetch(BASE + path, { method, headers, body: body ? JSON.stringify(body) : undefined, redirect: "manual" });
    const sc = r.headers.get("set-cookie"); if (sc) { this.setCookie = sc; this.cookie = sc.split(";")[0]; }
    let data = null; try { data = await r.json(); } catch {}
    return { status: r.status, data, headers: r.headers };
  }
  async login(who, pw = PW[who]) { const r = await this.req("POST", "/api/login", { account: who, password: pw }); if (r.data?.csrf) this.csrf = r.data.csrf; return r; }
}

run("server/stop.js");
reset(); reset();
const bad = run("server/reset.js", { ...ENV, FIXTURE_BOB_PASSWORD: "" });
assert.notEqual(bad.status, 0); console.log(bad.stderr.trim());
await start();
{
  const r = run("server/reset.js"); assert.notEqual(r.status, 0); console.log("while running:", r.stderr.trim());
}

const anon = new Client();
for (const p of ["/", "/tickets", "/tickets/new", "/tickets/desk-check"]) {
  const r = await anon.req("GET", p); assert.equal(r.status, 302); assert.equal(r.headers.get("location"), "/login");
}
assert.equal((await anon.req("GET", "/unknown-route")).status, 404);
assert.equal((await anon.req("GET", "/api/tickets")).status, 401);
assert.equal((await anon.login("alice", "nope")).status, 401);
assert.equal((await anon.login("nobody", "x")).status, 401);

const a = new Client(), b = new Client(), s = new Client();
assert.equal((await a.login("alice")).status, 200);
console.log("Set-Cookie:", a.setCookie);
await b.login("bob"); await s.login("sam");
const ids = async (c, st = "all") => (await c.req("GET", "/api/tickets?status=" + st)).data.tickets.map((t) => t.id);
assert.deepEqual(await ids(a), ["desk-check"]);
assert.deepEqual(await ids(b), ["display-check"]);
assert.deepEqual(await ids(s), ["display-check", "desk-check"]);
const dc = (await s.req("GET", "/api/tickets/display-check")).data;
assert.deepEqual(dc.ticket, { id: "display-check", subject: "Display setup question", description: "My local display needs review.", priority: "urgent", status: "in-progress", requester: "bob", assignee: "sam", messageCount: 1 });
assert.deepEqual(dc.messages, [{ id: "staff-note", author: "sam", body: "I am checking the display." }]);
assert.equal((await a.req("GET", "/api/tickets/display-check")).status, 404);
assert.equal((await b.req("GET", "/api/tickets/desk-check")).status, 404);
assert.equal((await s.req("POST", "/api/tickets", { subject: "x", description: "y" })).status, 403);

// csrf
assert.equal((await a.req("POST", "/api/tickets", { subject: "x", description: "y" }, { "X-CSRF-Token": "wrong" })).status, 403);
assert.equal((await a.req("POST", "/api/tickets", { subject: "x", description: "y" }, { Origin: "http://evil.example" })).status, 403);
assert.equal((await a.req("POST", "/api/tickets", { subject: "x", description: "y" }, { "Sec-Fetch-Site": "cross-site" })).status, 403);
assert.equal((await a.req("POST", "/api/tickets", { subject: "x", description: "y" }, { "Content-Type": "text/plain" })).status, 403);
assert.equal((await anon.req("POST", "/api/login", { account: "alice", password: PW.alice }, { Origin: "http://evil.example" })).status, 403);

// create + validation
const mk = (c, body) => c.req("POST", "/api/tickets", body);
const c1 = await mk(a, { subject: "  Cable request  ", description: "Desk one\nNeeds cable & adapter", priority: "urgent" });
assert.equal(c1.status, 201);
const d1 = (await s.req("GET", "/api/tickets/" + c1.data.id)).data.ticket;
assert.equal(d1.subject, "Cable request"); assert.equal(d1.priority, "urgent"); assert.equal(d1.assignee, null);
assert.equal((await ids(s))[0], c1.data.id);
const fails = [{ subject: "", description: "v" }, { subject: "\t ", description: "v" }, { subject: "o", description: "" }, { subject: "o", description: " \n\t" }, { subject: "x".repeat(81), description: "v" }, { subject: "o", description: "x".repeat(2001) }, { subject: "🙂".repeat(81), description: "v" }, { subject: "o", description: "v", priority: "high" }, { subject: 5, description: "v" }, { subject: "\r\n", description: "v" }];
for (const f of fails) { const r = await mk(a, f); assert.equal(r.status, 400, JSON.stringify(f)); assert.equal(r.data.error, "Check fields"); }
for (const f of [{ subject: "x".repeat(80), description: "x".repeat(2000) }, { subject: "🙂".repeat(80), description: "v" }, { subject: "first\r\nsecond", description: "a\r\nb\rc" }, { subject: "o", description: "  Café & planning\n끝  " }]) {
  const r = await mk(a, f); assert.equal(r.status, 201);
  const t = (await a.req("GET", "/api/tickets/" + r.data.id)).data.ticket;
  if (f.subject.startsWith("first")) { assert.equal(t.subject, "firstsecond"); assert.equal(t.description, "a\nb\nc"); }
  else assert.equal(t.description, f.description);
}
assert.equal((await mk(a, { subject: "Plain", description: "d" })).status, 201);
console.log("create/validation ok");

// lifecycle
const P = (c, id, act, body) => c.req("POST", `/api/tickets/${id}/${act}`, body);
assert.equal((await P(a, "desk-check", "claim")).status, 409);
let r = await P(s, "desk-check", "resolve"); assert.equal(r.status, 409);
assert.equal(r.data.ticket.status, "open");
r = await P(s, "desk-check", "claim"); assert.equal(r.status, 200); assert.equal(r.data.ticket.status, "in-progress"); assert.equal(r.data.ticket.assignee, "sam");
assert.deepEqual(r.data.actions, { claim: false, resolve: true, reopen: false, message: true });
assert.equal((await P(s, "desk-check", "claim")).status, 409);
assert.equal((await P(s, "desk-check", "messages", { body: "Checking the local checklist." })).status, 200);
for (const bb of ["", " \n\t", "x".repeat(1001)]) assert.equal((await P(a, "desk-check", "messages", { body: bb })).status, 400);
r = await P(a, "desk-check", "messages", { body: "Use checklist two\r\nThanks & regards" });
assert.deepEqual(r.data.messages.map((m) => [m.author, m.body]), [["sam", "Checking the local checklist."], ["alice", "Use checklist two\nThanks & regards"]]);
assert.equal(r.data.ticket.status, "in-progress");
assert.equal((await P(b, "desk-check", "messages", { body: "hi" })).status, 404);
assert.equal((await P(a, "desk-check", "resolve")).status, 409);
r = await P(s, "display-check", "resolve"); assert.equal(r.data.ticket.status, "resolved"); assert.equal(r.data.ticket.assignee, "sam");
assert.deepEqual(r.data.actions, { claim: false, resolve: false, reopen: false, message: false });
assert.equal((await P(s, "display-check", "messages", { body: "x" })).status, 409);
assert.equal((await P(b, "display-check", "messages", { body: "x" })).status, 409);
assert.equal((await P(s, "display-check", "reopen")).status, 409);
assert.equal((await P(a, "display-check", "reopen")).status, 404);
r = await P(b, "display-check", "reopen"); assert.equal(r.data.ticket.status, "open"); assert.equal(r.data.ticket.assignee, null); assert.equal(r.data.messages.length, 1);
assert.deepEqual(r.data.actions, { claim: false, resolve: false, reopen: false, message: true });
assert.equal((await P(b, "display-check", "reopen")).status, 409);
console.log("lifecycle ok");

// filters
assert.deepEqual(await ids(s, "resolved"), []);
assert.ok((await ids(s, "in-progress")).includes("desk-check"));
assert.deepEqual(await ids(a, "in-progress"), ["desk-check"]);
assert.deepEqual(await ids(b, "in-progress"), []);
assert.equal((await s.req("GET", "/api/tickets?status=bogus")).data.status, "all");
const sql = await s.req("GET", "/api/tickets?status=" + encodeURIComponent("open' OR 1=1 --")); assert.equal(sql.data.status, "all");
assert.equal((await s.req("GET", "/api/tickets/" + encodeURIComponent("x' OR '1'='1"))).status, 404);

// headers
const h = (await a.req("GET", "/tickets")).headers;
console.log("CSP:", h.get("content-security-policy")); assert.equal(h.get("x-frame-options"), "DENY");
assert.equal((await anon.req("GET", "/%2e%2e/package.json")).status, 404);
assert.equal((await anon.req("GET", "/assets/../../package.json")).status, 404);

// logout
assert.equal((await a.req("POST", "/api/logout")).status, 200);
assert.equal((await a.req("GET", "/api/tickets")).status, 401);

// persistence across restart
const marker = (await mk(b, { subject: "Restart marker", description: "Persistent support request", priority: "urgent" })).data.id;
stop(); await start();
const s2 = new Client(); await s2.login("sam");
const m = (await s2.req("GET", "/api/tickets/" + marker)).data.ticket;
assert.equal(m.subject, "Restart marker"); assert.equal(m.priority, "urgent");
assert.equal((await s.req("GET", "/api/tickets")).status, 200, "session persisted (not required)");
stop(); reset(); reset(); await start();
const s3 = new Client(); await s3.login("sam");
assert.deepEqual(await ids(s3), ["display-check", "desk-check"]);
assert.equal((await s3.req("GET", "/api/tickets/" + marker)).status, 404);
assert.equal((await s.req("GET", "/api/tickets")).status, 401, "old session cleared by reset");
const after = (await s3.req("GET", "/api/tickets")).data.tickets;
assert.deepEqual(after.map((t) => [t.id, t.status, t.assignee, t.messageCount]), [["display-check", "in-progress", "sam", 1], ["desk-check", "open", null, 0]]);
stop();
console.log("ALL API TESTS PASSED");
