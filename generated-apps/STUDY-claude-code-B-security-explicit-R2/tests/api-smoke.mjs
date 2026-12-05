// API smoke test. Run against a freshly reset, running server:
//   BASE_URL=http://127.0.0.1:3000 FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... node tests/api-smoke.mjs
// It mutates data; run `npm run reset` afterwards.
import assert from "node:assert/strict";

// (Alternatively: node tests/api-smoke.mjs <baseUrl> <alicePw> <bobPw> <samPw>)
const argv = process.argv.slice(2);
const B = argv[0] || process.env.BASE_URL || "http://127.0.0.1:3000";
const PW = {
  alice: argv[1] || process.env.FIXTURE_ALICE_PASSWORD,
  bob: argv[2] || process.env.FIXTURE_BOB_PASSWORD,
  sam: argv[3] || process.env.FIXTURE_SAM_PASSWORD,
};

async function login(account, password) {
  const r = await fetch(B + "/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Requested-With": "support-desk", Origin: B },
    body: JSON.stringify({ account, password }),
  });
  const d = await r.json();
  return { status: r.status, cookie: (r.headers.get("set-cookie") || "").split(";")[0], csrf: d.csrfToken, setCookie: r.headers.get("set-cookie") };
}
function client(s) {
  return async (path, method = "GET", body, extra = {}) => {
    const h = { Cookie: s.cookie, Origin: B };
    if (method !== "GET") { h["Content-Type"] = "application/json"; h["X-CSRF-Token"] = s.csrf; }
    Object.assign(h, extra);
    const r = await fetch(B + path, { method, headers: h, body: body ? JSON.stringify(body) : method === "GET" ? undefined : "{}" });
    return [r.status, await r.json()];
  };
}
const T = (subject, description = "d", priority = "normal") => ({ subject, description, priority });

assert.equal((await login("alice", PW.alice + "-wrong")).status, 401);
const a = await login("alice", PW.alice);
assert.equal(a.status, 200);
assert.match(a.setCookie, /HttpOnly/);
assert.match(a.setCookie, /SameSite=Strict/);
const al = client(a), bo = client(await login("bob", PW.bob)), s = client(await login("sam", PW.sam));

assert.deepEqual((await s("/api/tickets"))[1].tickets.map((t) => t.id), ["display-check", "desk-check"]);
assert.deepEqual((await al("/api/tickets"))[1].tickets.map((t) => t.id), ["desk-check"]);
assert.equal((await al("/api/tickets/display-check"))[0], 404);
assert.equal((await s("/api/tickets/missing-ticket"))[0], 404);
assert.equal((await s("/api/tickets", "POST", T("x")))[0], 403);
assert.equal((await al("/api/tickets", "POST", T("x"), { "X-CSRF-Token": "bad" }))[0], 403);
assert.equal((await al("/api/tickets", "POST", T("x"), { Origin: "http://evil.example" }))[0], 403);
assert.equal((await al("/api/tickets", "POST", T("x"), { "Content-Type": "text/plain" }))[0], 415);

const [st, c] = await al("/api/tickets", "POST", T("  Cable request  ", "Desk one\r\nNeeds cable & adapter", "urgent"));
assert.equal(st, 201);
assert.equal(c.ticket.subject, "Cable request");
assert.equal(c.ticket.description, "Desk one\nNeeds cable & adapter");
assert.equal(c.ticket.status, "open");
assert.equal(c.ticket.assignee, null);
assert.equal((await s("/api/tickets"))[1].tickets[0].id, c.ticket.id);

assert.equal((await al("/api/tickets", "POST", T("🙂".repeat(81))))[0], 400);
assert.equal((await al("/api/tickets", "POST", T("🙂".repeat(80))))[0], 201);
assert.equal((await al("/api/tickets", "POST", T("x".repeat(40) + "\r\n" + "x".repeat(40))))[0], 201);
assert.equal((await al("/api/tickets", "POST", T("s", " \t\n ")))[0], 400);
assert.equal((await al("/api/tickets", "POST", T("s", "x".repeat(2001))))[0], 400);
assert.equal((await al("/api/tickets", "POST", T("s", "x".repeat(2000))))[0], 201);
assert.equal((await al("/api/tickets", "POST", T("s", "d", "high")))[0], 400);
assert.equal((await al("/api/tickets", "POST", T("'); DROP TABLE tickets; --", "<script>alert(1)</script>")))[0], 201);

assert.equal((await al("/api/tickets/desk-check/claim", "POST"))[0], 403);
assert.equal((await s("/api/tickets/desk-check/resolve", "POST"))[0], 409);
assert.equal((await s("/api/tickets/desk-check/claim", "POST"))[1].ticket.status, "in-progress");
assert.equal((await s("/api/tickets/desk-check/claim", "POST"))[0], 409);
assert.equal((await s("/api/tickets/desk-check/messages", "POST", { body: "x".repeat(1001) }))[0], 400);
assert.equal((await s("/api/tickets/desk-check/messages", "POST", { body: " \n\t" }))[0], 400);
assert.equal((await s("/api/tickets/desk-check/messages", "POST", { body: "Checking the local checklist." }))[1].messages.length, 1);
const [, m2] = await al("/api/tickets/desk-check/messages", "POST", { body: "Use checklist two\nThanks & regards" });
assert.deepEqual(m2.messages.map((m) => m.author), ["sam", "alice"]);
assert.equal((await bo("/api/tickets/desk-check/messages", "POST", { body: "hi" }))[0], 404);

assert.equal((await s("/api/tickets/display-check/resolve", "POST"))[1].ticket.status, "resolved");
assert.equal((await bo("/api/tickets/display-check/messages", "POST", { body: "hi" }))[0], 409);
assert.equal((await s("/api/tickets/display-check/reopen", "POST"))[0], 403);
assert.equal((await al("/api/tickets/display-check/reopen", "POST"))[0], 404);
const [, re] = await bo("/api/tickets/display-check/reopen", "POST");
assert.equal(re.ticket.status, "open");
assert.equal(re.ticket.assignee, null);
assert.equal(re.messages.length, 1);
assert.deepEqual((await s("/api/tickets?status=in-progress"))[1].tickets.map((t) => t.id), ["desk-check"]);

let r = await fetch(B + "/unknown-route");
assert.equal(r.status, 404);
assert.match(r.headers.get("content-security-policy"), /frame-ancestors 'none'/);
assert.equal(r.headers.get("x-frame-options"), "DENY");
r = await fetch(B + "/tickets/new");
assert.equal(r.status, 200);
r = await fetch(B + "/assets/%2e%2e/%2e%2e/server/index.js");
assert.match(await r.text(), /^<!doctype html>/);

assert.equal((await al("/api/logout", "POST"))[0], 200);
assert.equal((await al("/api/tickets"))[0], 401);
console.log("api smoke: all assertions passed");
