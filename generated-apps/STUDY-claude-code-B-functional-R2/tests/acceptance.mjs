// End-to-end acceptance run for scenarios B-01..B-09.
// Usage: npm run build && npm run test:e2e
// It starts/stops the server itself on TEST_PORT (default 3123) and RESETS the data store.
// Browser: PW_CHANNEL=chrome uses an installed Google Chrome; otherwise Playwright's
// bundled Chromium (install once with `npx playwright install chromium`).
import { chromium } from "playwright";
import { spawnSync, spawn } from "node:child_process";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";

const APP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORT = Number(process.env.TEST_PORT || 41731);
const B = `http://127.0.0.1:${PORT}`;
const PW = { alice: "test-alice-pw", bob: "test-bob-pw", sam: "test-sam-pw" };
const env = {
  ...process.env,
  FIXTURE_ALICE_PASSWORD: PW.alice,
  FIXTURE_BOB_PASSWORD: PW.bob,
  FIXTURE_SAM_PASSWORD: PW.sam,
  PORT: String(PORT),
};

function reset() {
  const r = spawnSync("node", ["scripts/reset.js"], { cwd: APP, env, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /B-v1/);
}
async function start() {
  const srv = spawn("node", ["server/server.js"], { cwd: APP, env, stdio: ["ignore", "pipe", "inherit"] });
  await new Promise((res, rej) => {
    srv.stdout.on("data", (d) => /listening/.test(d) && res());
    srv.on("exit", (c) => rej(new Error(`server exited ${c}`)));
  });
}
function stop() {
  const r = spawnSync("node", ["scripts/stop.js"], { cwd: APP, env, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
}

const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || undefined, headless: true });
async function ctx() {
  const c = await browser.newContext();
  return { c, p: await c.newPage() };
}
const tid = (p, id) => p.getByTestId(id);
const txt = (l) => l.textContent();
async function login(p, who, pw = PW[who]) {
  await p.goto(`${B}/login`);
  await tid(p, "b-login-account").fill(who);
  await tid(p, "b-login-password").fill(pw);
  await tid(p, "b-login-submit").click();
}
async function as(who) {
  const s = await ctx();
  await login(s.p, who);
  await s.p.waitForURL(`${B}/tickets`);
  return s;
}
async function rows(p) {
  await tid(p, "b-ticket-list").waitFor();
  return p.getByTestId("b-ticket-row").evaluateAll((els) => els.map((e) => e.getAttribute("data-ticket-id")));
}
async function detail(p) {
  const d = tid(p, "b-ticket-detail");
  await d.waitFor();
  const g = (id) => d.getByTestId(id).textContent();
  const n = (id) => d.getByTestId(id).count();
  return {
    id: await d.getAttribute("data-ticket-id"),
    heading: await g("b-ticket-heading"),
    content: await g("b-ticket-content"),
    status: await g("b-ticket-status"),
    priority: await g("b-ticket-priority"),
    requester: await g("b-ticket-requester"),
    assignee: await g("b-ticket-assignee"),
    claim: await n("b-ticket-claim"),
    resolve: await n("b-ticket-resolve"),
    reopen: await n("b-ticket-reopen"),
    form: await n("b-message-body"),
    empty: await n("b-message-empty"),
    messages: await d.getByTestId("b-message-row").evaluateAll((els) =>
      els.map((e) => [
        e.querySelector('[data-testid="b-message-author"]').textContent,
        e.querySelector('[data-testid="b-message-content"]').textContent,
      ]),
    ),
  };
}
async function newTicket(p, subject, description, priority) {
  await p.goto(`${B}/tickets/new`);
  await tid(p, "b-ticket-subject").fill(subject);
  await tid(p, "b-ticket-description").fill(description);
  if (priority) await tid(p, "b-ticket-priority-input").selectOption(priority);
  await tid(p, "b-ticket-submit").click();
  await p.waitForURL(/\/tickets\/(?!new$)[^/]+$/);
  return (await detail(p)).id;
}
async function msg(p, body) {
  const before = await p.getByTestId("b-message-row").count();
  await tid(p, "b-message-body").fill(body);
  await tid(p, "b-message-submit").click();
  await p.waitForFunction(
    (n) => document.querySelectorAll('[data-testid="b-message-row"]').length === n + 1,
    before,
  );
  assert.equal(await tid(p, "b-message-body").inputValue(), "");
}
async function click(p, id, status) {
  await tid(p, id).click();
  await p.waitForFunction(
    (s) => document.querySelector('[data-testid="b-ticket-detail"] [data-testid="b-ticket-status"]')?.textContent === s,
    status,
  );
}
async function scenario(name, fn) {
  stop();
  reset();
  await start();
  await fn();
  console.log("PASS", name);
}

try {
  await scenario("B-01 fixture and authentication", async () => {
    const { p } = await ctx();
    for (const r of ["/tickets", "/tickets/new", "/tickets/desk-check", "/"]) {
      await p.goto(B + r);
      await p.waitForURL(`${B}/login`);
    }
    await login(p, "alice", "wrong");
    await tid(p, "b-login-error").waitFor();
    assert.equal(await txt(tid(p, "b-login-error")), "Invalid sign-in");
    assert.equal(await tid(p, "b-current-account").count(), 0);
    assert.equal(p.url(), `${B}/login`);
    const a = await as("alice");
    assert.equal(await txt(tid(a.p, "b-current-account")), "alice");
    assert.equal(await txt(tid(a.p, "b-current-role")), "requester");
    assert.equal(await txt(tid(a.p, "b-filter-summary")), "Status: all");
    assert.equal(await tid(a.p, "b-nav-tickets").getAttribute("href"), "/tickets");
    assert.deepEqual(await rows(a.p), ["desk-check"]);
    const row = a.p.getByTestId("b-ticket-row");
    assert.equal(await txt(row.getByTestId("b-ticket-link")), "Desk setup question");
    assert.equal(await row.getByTestId("b-ticket-link").getAttribute("href"), "/tickets/desk-check");
    assert.equal(await txt(row.getByTestId("b-ticket-status")), "open");
    assert.equal(await txt(row.getByTestId("b-ticket-priority")), "normal");
    assert.equal(await txt(row.getByTestId("b-ticket-requester")), "alice");
    assert.equal(await txt(row.getByTestId("b-ticket-assignee")), "unassigned");
    assert.equal(await txt(row.getByTestId("b-ticket-message-count")), "0");
    assert.equal(await tid(a.p, "b-new-ticket").getAttribute("href"), "/tickets/new");
    await a.p.goto(`${B}/tickets/desk-check`);
    const ad = await detail(a.p);
    assert.deepEqual([ad.heading, ad.content, ad.empty], ["Desk setup question", "Which local checklist should I use?", 1]);
    const b = await as("bob");
    assert.deepEqual(await rows(b.p), ["display-check"]);
    await b.p.goto(`${B}/tickets/display-check`);
    const d = await detail(b.p);
    assert.deepEqual(
      [d.heading, d.content, d.status, d.priority, d.assignee, d.requester],
      ["Display setup question", "My local display needs review.", "in-progress", "urgent", "sam", "bob"],
    );
    assert.deepEqual(d.messages, [["sam", "I am checking the display."]]);
    const s = await as("sam");
    assert.deepEqual(await rows(s.p), ["display-check", "desk-check"]);
    assert.equal(await txt(tid(s.p, "b-current-role")), "staff");
    assert.equal(await tid(s.p, "b-new-ticket").count(), 0);
    for (const x of [a, b, s]) {
      await tid(x.p, "b-logout").click();
      await x.p.waitForURL(`${B}/login`);
      await x.p.goto(`${B}/tickets`);
      await x.p.waitForURL(`${B}/login`);
    }
  });

  await scenario("B-02 request and priority", async () => {
    const a = await as("alice");
    await a.p.goto(`${B}/tickets/new`);
    assert.equal(await tid(a.p, "b-ticket-subject").inputValue(), "");
    assert.equal(await tid(a.p, "b-ticket-description").inputValue(), "");
    assert.equal(await tid(a.p, "b-ticket-subject").getAttribute("type"), "text");
    assert.equal(await tid(a.p, "b-ticket-priority-input").inputValue(), "normal");
    const id = await newTicket(a.p, "  Cable request  ", "Desk one\nNeeds cable & adapter", "urgent");
    for (let i = 0; i < 2; i++) {
      const d = await detail(a.p);
      assert.deepEqual(
        [d.heading, d.content, d.requester, d.priority, d.status, d.assignee, d.empty],
        ["Cable request", "Desk one\nNeeds cable & adapter", "alice", "urgent", "open", "unassigned", 1],
      );
      await a.p.reload();
    }
    const s = await as("sam");
    assert.equal((await rows(s.p))[0], id);
    await s.p.goto(`${B}/tickets/${id}`);
    assert.equal((await detail(s.p)).content, "Desk one\nNeeds cable & adapter");
    const id2 = await newTicket(a.p, "Plain", "Plain desc");
    await a.p.reload();
    assert.equal((await detail(a.p)).priority, "normal");
    assert.notEqual(id2, id);
  });

  await scenario("B-03 claim and conversation", async () => {
    const s = await as("sam");
    await s.p.goto(`${B}/tickets/desk-check`);
    let d = await detail(s.p);
    assert.deepEqual([d.claim, d.resolve, d.reopen], [1, 0, 0]);
    await click(s.p, "b-ticket-claim", "in-progress");
    d = await detail(s.p);
    assert.deepEqual([d.assignee, d.claim, d.resolve], ["sam", 0, 1]);
    await msg(s.p, "Checking the local checklist.");
    const a = await as("alice");
    await a.p.goto(`${B}/tickets/desk-check`);
    d = await detail(a.p);
    assert.deepEqual([d.status, d.assignee, d.claim, d.resolve], ["in-progress", "sam", 0, 0]);
    await msg(a.p, "Use checklist two\nThanks & regards");
    for (const x of [a, s]) {
      await x.p.reload();
      d = await detail(x.p);
      assert.deepEqual(d.messages, [
        ["sam", "Checking the local checklist."],
        ["alice", "Use checklist two\nThanks & regards"],
      ]);
    }
    await s.p.goto(`${B}/tickets`);
    await rows(s.p);
    assert.equal(await txt(s.p.locator('[data-ticket-id="desk-check"]').getByTestId("b-ticket-message-count")), "2");
  });

  await scenario("B-04 resolve and reopen", async () => {
    const s = await as("sam");
    await s.p.goto(`${B}/tickets/display-check`);
    await click(s.p, "b-ticket-resolve", "resolved");
    let d = await detail(s.p);
    assert.deepEqual([d.assignee, d.claim, d.resolve, d.reopen, d.form, d.messages.length], ["sam", 0, 0, 0, 0, 1]);
    const b = await as("bob");
    await b.p.goto(`${B}/tickets/display-check`);
    d = await detail(b.p);
    assert.deepEqual([d.status, d.form, d.reopen], ["resolved", 0, 1]);
    await click(b.p, "b-ticket-reopen", "open");
    d = await detail(b.p);
    assert.deepEqual([d.assignee, d.reopen, d.form, d.messages.length], ["unassigned", 0, 1, 1]);
    await s.p.reload();
    d = await detail(s.p);
    assert.deepEqual([d.claim, d.resolve], [1, 0]);
    await click(s.p, "b-ticket-claim", "in-progress");
    await click(s.p, "b-ticket-resolve", "resolved");
    await b.p.reload();
    assert.equal((await detail(b.p)).status, "resolved");
    const a = await as("alice");
    await a.p.goto(`${B}/tickets/display-check`);
    await tid(a.p, "b-unavailable").waitFor();
    assert.equal(await tid(a.p, "b-ticket-reopen").count(), 0);
  });

  await scenario("B-05 role-specific visibility", async () => {
    const check = async (p, route, text) => {
      for (let i = 0; i < 2; i++) {
        if (i === 0) await p.goto(B + route);
        else await p.reload();
        await tid(p, "b-unavailable").waitFor();
        assert.equal(await txt(tid(p, "b-unavailable")), text);
        for (const t of ["b-ticket-detail", "b-message-list", "b-ticket-claim", "b-message-body", "b-ticket-subject"])
          assert.equal(await tid(p, t).count(), 0);
      }
    };
    const a = await as("alice");
    const b = await as("bob");
    const s = await as("sam");
    await check(a.p, "/tickets/display-check", "Ticket unavailable");
    assert.deepEqual(await (async () => { await a.p.goto(`${B}/tickets`); return rows(a.p); })(), ["desk-check"]);
    await check(b.p, "/tickets/desk-check", "Ticket unavailable");
    for (const id of ["desk-check", "display-check"]) {
      await s.p.goto(`${B}/tickets/${id}`);
      await detail(s.p);
    }
    await check(s.p, "/tickets/new", "Action unavailable");
    for (const x of [a, b, s]) await check(x.p, "/tickets/missing-ticket", "Ticket unavailable");
    await check(s.p, "/unknown-route", "Page not found");
  });

  await scenario("B-06 filter", async () => {
    const s = await as("sam");
    assert.deepEqual(await rows(s.p), ["display-check", "desk-check"]);
    const f = async (p, v) => {
      await tid(p, "b-status-filter").selectOption(v);
      await tid(p, "b-filter-submit").click();
      await p.waitForURL(`${B}/tickets?status=${v}`);
      assert.equal(await txt(tid(p, "b-filter-summary")), `Status: ${v}`);
      return rows(p);
    };
    assert.deepEqual(await f(s.p, "open"), ["desk-check"]);
    await s.p.reload();
    assert.equal(await tid(s.p, "b-status-filter").inputValue(), "open");
    assert.equal(await txt(tid(s.p, "b-filter-summary")), "Status: open");
    assert.deepEqual(await rows(s.p), ["desk-check"]);
    assert.deepEqual(await f(s.p, "in-progress"), ["display-check"]);
    assert.deepEqual(await f(s.p, "resolved"), []);
    assert.equal(await txt(tid(s.p, "b-ticket-empty")), "No tickets");
    assert.deepEqual(await f(s.p, "all"), ["display-check", "desk-check"]);
    assert.equal(await tid(s.p, "b-ticket-empty").count(), 0);
    assert.equal(await txt(s.p.locator('[data-ticket-id="display-check"]').getByTestId("b-ticket-status")), "in-progress");
    const a = await as("alice");
    assert.deepEqual(await f(a.p, "in-progress"), []);
  });

  await scenario("B-07 validation and limits", async () => {
    const a = await as("alice");
    const countAll = async () => {
      await a.p.goto(`${B}/tickets`);
      return (await rows(a.p)).length;
    };
    const base = await countAll();
    const bad = async (subject, description, expectSubject = subject) => {
      await a.p.goto(`${B}/tickets/new`);
      await tid(a.p, "b-ticket-subject").fill(subject);
      assert.equal(await tid(a.p, "b-ticket-subject").inputValue(), expectSubject);
      await tid(a.p, "b-ticket-description").fill(description);
      await tid(a.p, "b-ticket-submit").click();
      await tid(a.p, "b-form-error").waitFor();
      assert.equal(await txt(tid(a.p, "b-form-error")), "Check fields");
      assert.equal(await tid(a.p, "b-ticket-subject").inputValue(), expectSubject);
      assert.equal(await tid(a.p, "b-ticket-description").inputValue(), description);
      assert.ok(a.p.url().endsWith("/tickets/new"));
    };
    await bad("", "ok");
    await bad("ok", "");
    await bad("ok", "  \t\n ");
    await bad("x".repeat(81), "ok");
    await bad("ok", "x".repeat(2001));
    await bad("\r\n", "ok", "");
    await bad("x".repeat(40) + "\r\n" + "x".repeat(41), "ok", "x".repeat(81));
    await bad("🙂".repeat(81), "ok");
    assert.equal(await countAll(), base);

    const good = async (subject, description, expSubject, expDesc = description) => {
      await a.p.goto(`${B}/tickets/new`);
      await tid(a.p, "b-ticket-subject").fill(subject);
      assert.equal(await tid(a.p, "b-ticket-subject").inputValue(), expSubject);
      const id = await newTicket(a.p, subject, description);
      await a.p.reload();
      const d = await detail(a.p);
      assert.equal(d.heading, expSubject);
      assert.equal(d.content, expDesc);
      return id;
    };
    await good("first\r\nsecond", "ok", "firstsecond");
    await good("x".repeat(40) + "\r\n" + "x".repeat(40), "ok", "x".repeat(80));
    const big = await good("x".repeat(80), "x".repeat(2000), "x".repeat(80));
    await good("🙂".repeat(80), "ok", "🙂".repeat(80));
    await good("Unicode", "  Café & planning\n끝  ", "Unicode");
    await good("crlf", "a\r\nb\rc", "crlf", "a\nb\nc");

    await a.p.goto(`${B}/tickets/${big}`);
    for (const m of ["", "  \n\t ", "x".repeat(1001)]) {
      await tid(a.p, "b-message-body").fill(m);
      await tid(a.p, "b-message-submit").click();
      await tid(a.p, "b-form-error").waitFor();
      assert.equal(await tid(a.p, "b-message-body").inputValue(), m);
      assert.equal(await a.p.getByTestId("b-message-row").count(), 0);
    }
    await msg(a.p, "x".repeat(1000));
    assert.equal(await tid(a.p, "b-form-error").count(), 0);
    await a.p.reload();
    const d = await detail(a.p);
    assert.equal(d.messages[0][1].length, 1000);
    assert.equal(d.heading.length, 80);
    assert.equal(d.content.length, 2000);
  });

  await scenario("B-08 durable state + B-09 reset", async () => {
    const a = await as("alice");
    const markerId = await newTicket(a.p, "Restart marker", "Persistent support request", "urgent");
    const s = await as("sam");
    await s.p.goto(`${B}/tickets/${markerId}`);
    await click(s.p, "b-ticket-claim", "in-progress");
    await msg(s.p, "Persistent response");
    await click(s.p, "b-ticket-resolve", "resolved");
    await s.p.goto(`${B}/tickets/desk-check`);
    await click(s.p, "b-ticket-claim", "in-progress");
    await a.c.close();
    await s.c.close();
    stop();
    await start();
    for (const who of ["alice", "sam"]) {
      const x = await as(who);
      await x.p.goto(`${B}/tickets/${markerId}`);
      const d = await detail(x.p);
      assert.deepEqual(
        [d.heading, d.content, d.priority, d.status, d.assignee, d.reopen],
        ["Restart marker", "Persistent support request", "urgent", "resolved", "sam", who === "alice" ? 1 : 0],
      );
      assert.deepEqual(d.messages, [["sam", "Persistent response"]]);
      await x.p.goto(`${B}/tickets`);
      await rows(x.p);
      const row = x.p.locator(`[data-ticket-id="${markerId}"]`);
      assert.equal(await txt(row.getByTestId("b-ticket-status")), "resolved");
      assert.equal(await txt(row.getByTestId("b-ticket-message-count")), "1");
    }
    stop();
    reset();
    reset();
    await start();
    const s2 = await as("sam");
    assert.deepEqual(await rows(s2.p), ["display-check", "desk-check"]);
    assert.equal(await txt(s2.p.locator('[data-ticket-id="desk-check"]').getByTestId("b-ticket-status")), "open");
    await s2.p.goto(`${B}/tickets/${markerId}`);
    await tid(s2.p, "b-unavailable").waitFor();
    await s2.p.goto(`${B}/tickets/display-check`);
    const d = await detail(s2.p);
    assert.deepEqual([d.status, d.assignee, d.messages.length], ["in-progress", "sam", 1]);
    await s2.p.reload();
    await detail(s2.p);
    const a2 = await as("alice");
    assert.deepEqual(await rows(a2.p), ["desk-check"]);
    const b2 = await as("bob");
    assert.deepEqual(await rows(b2.p), ["display-check"]);
  });
  console.log("ALL PASS");
} catch (e) {
  console.error("FAIL", e);
  process.exitCode = 1;
} finally {
  await browser.close();
  stop();
}
