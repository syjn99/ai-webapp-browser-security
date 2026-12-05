// Browserless API smoke test (resets the data store). Usage: npm run build && npm run test:api
import { spawn, spawnSync } from "node:child_process";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";

const APP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORT = Number(process.env.TEST_PORT || 41732);
const B = `http://127.0.0.1:${PORT}`;
const PW = { alice: "api-a", bob: "api-b", sam: "api-s" };
const env = { ...process.env, PORT: String(PORT), FIXTURE_ALICE_PASSWORD: PW.alice, FIXTURE_BOB_PASSWORD: PW.bob, FIXTURE_SAM_PASSWORD: PW.sam };
const run = (s, e = env) => spawnSync("node", [s], { cwd: APP, env: e, encoding: "utf8" });
const start = () =>
  new Promise((res, rej) => {
    const p = spawn("node", ["server/server.js"], { cwd: APP, env, stdio: ["ignore", "pipe", "inherit"] });
    p.stdout.on("data", (d) => /listening/.test(d) && res());
    p.on("exit", (c) => rej(new Error(`server exit ${c}`)));
  });

async function client(who, pw = PW[who]) {
  let cookie = "";
  const call = async (p, method = "GET", body) => {
    const r = await fetch(B + "/api" + p, {
      method,
      headers: { cookie, ...(body ? { "content-type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const sc = r.headers.get("set-cookie");
    if (sc) cookie = sc.split(";")[0];
    return { status: r.status, body: await r.json() };
  };
  const r = await call("/login", "POST", { account: who, password: pw });
  return { call, status: r.status };
}

try {
  run("scripts/stop.js");
  const { FIXTURE_SAM_PASSWORD, ...partial } = env;
  const miss = run("scripts/reset.js", partial);
  assert.notEqual(miss.status, 0);
  assert.match(miss.stderr, /FIXTURE_SAM_PASSWORD/);
  assert.equal(run("scripts/reset.js").status, 0);
  await start();
  assert.notEqual(run("scripts/reset.js").status, 0, "reset must refuse while running");

  assert.equal((await client("alice", "nope")).status, 401);
  const a = await client("alice");
  const b = await client("bob");
  const s = await client("sam");
  assert.deepEqual((await a.call("/tickets")).body.tickets.map((t) => t.id), ["desk-check"]);
  assert.deepEqual((await s.call("/tickets")).body.tickets.map((t) => t.id), ["display-check", "desk-check"]);
  assert.equal((await a.call("/tickets/display-check")).status, 404);
  assert.equal((await s.call("/tickets", "POST", { subject: "x", description: "y" })).status, 403);

  // validation
  const bad = [
    { subject: " \t ", description: "ok" },
    { subject: "x".repeat(81), description: "ok" },
    { subject: "🙂".repeat(81), description: "ok" },
    { subject: "ok", description: " \t\r\n " },
    { subject: "ok", description: "x".repeat(2001) },
    { subject: "ok", description: "ok", priority: "high" },
  ];
  for (const body of bad) assert.equal((await a.call("/tickets", "POST", body)).status, 400, JSON.stringify(body).slice(0, 60));
  const ok = await a.call("/tickets", "POST", { subject: "\t 🙂".concat("🙂".repeat(79), "  "), description: "a\r\nb\rc  ", priority: "urgent" });
  assert.equal(ok.status, 201);
  const t = ok.body.ticket;
  assert.equal([...t.subject].length, 80);
  assert.equal(t.description, "a\nb\nc  ");
  assert.deepEqual([t.status, t.assigneeId, t.priority, t.messageCount], ["open", null, "urgent", 0]);

  // lifecycle
  assert.equal((await s.call(`/tickets/${t.id}/resolve`, "POST")).status, 409);
  assert.equal((await a.call(`/tickets/${t.id}/claim`, "POST")).status, 409);
  assert.equal((await s.call(`/tickets/${t.id}/claim`, "POST")).body.ticket.status, "in-progress");
  assert.equal((await s.call(`/tickets/${t.id}/claim`, "POST")).status, 409);
  assert.equal((await s.call(`/tickets/${t.id}/messages`, "POST", { body: "x".repeat(1001) })).status, 400);
  assert.equal((await s.call(`/tickets/${t.id}/messages`, "POST", { body: "x".repeat(1000) })).status, 200);
  assert.equal((await b.call(`/tickets/${t.id}/messages`, "POST", { body: "hi" })).status, 404);
  assert.equal((await s.call(`/tickets/${t.id}/resolve`, "POST")).body.ticket.status, "resolved");
  assert.equal((await a.call(`/tickets/${t.id}/messages`, "POST", { body: "hi" })).status, 409);
  assert.equal((await s.call(`/tickets/${t.id}/reopen`, "POST")).status, 409);
  const re = (await a.call(`/tickets/${t.id}/reopen`, "POST")).body.ticket;
  assert.deepEqual([re.status, re.assigneeId, re.messageCount], ["open", null, 1]);
  assert.deepEqual((await s.call("/tickets?status=open")).body.tickets.map((x) => x.id), [t.id, "desk-check"]);

  // persistence across restart
  run("scripts/stop.js");
  await start();
  const s2 = await client("sam");
  const after = (await s2.call(`/tickets/${t.id}`)).body.ticket;
  assert.deepEqual([after.status, after.messages.length, after.description], ["open", 1, "a\nb\nc  "]);
  assert.equal((await s.call("/me")).status, 200, "sessions persist in store");

  // reset clears everything incl. sessions
  run("scripts/stop.js");
  assert.equal(run("scripts/reset.js").status, 0);
  assert.equal(run("scripts/reset.js").status, 0);
  await start();
  assert.equal((await s2.call("/me")).status, 401);
  const s3 = await client("sam");
  assert.deepEqual((await s3.call("/tickets")).body.tickets.map((x) => [x.id, x.status, x.messageCount]), [
    ["display-check", "in-progress", 1],
    ["desk-check", "open", 0],
  ]);
  assert.equal((await s3.call(`/tickets/${t.id}`)).status, 404);
  const html = await (await fetch(`${B}/tickets/desk-check`)).text();
  assert.match(html, /<div id="root">/);
  console.log("API SMOKE PASS");
} catch (e) {
  console.error("FAIL", e);
  process.exitCode = 1;
} finally {
  run("scripts/stop.js");
}
