// Optional browser acceptance check (not needed to build or run the app).
// Requires Google Chrome and playwright-core, which is NOT a project dependency:
//   npm install --prefix /some/dir playwright-core@1
//   PLAYWRIGHT_CORE=/some/dir/node_modules/playwright-core/index.mjs node scripts/e2e.mjs
// It resets the data store, runs on PORT 3124, and stops the server when done.
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

//   (or pass that path as the first argument instead of PLAYWRIGHT_CORE)
const pwPath = process.argv[2] || process.env.PLAYWRIGHT_CORE;
const spec = pwPath ? pathToFileURL(pwPath).href : "playwright-core";
const { chromium } = await import(spec);

const APP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORT = "3124";
const B = `http://127.0.0.1:${PORT}`;
const PW = { alice: "e2e-alice", bob: "e2e-bob", sam: "e2e-sam" };
const env = { ...process.env, PORT, FIXTURE_ALICE_PASSWORD: PW.alice, FIXTURE_BOB_PASSWORD: PW.bob, FIXTURE_SAM_PASSWORD: PW.sam };
const sh = (...a) => execFileSync("node", a, { cwd: APP, env, stdio: "inherit" });
const stop = () => sh("server/daemon.js", "stop");
const start = () => sh("server/daemon.js", "start");
const reset = () => { stop(); sh("server/reset.js"); start(); };

const browser = await chromium.launch({ channel: "chrome", headless: true });
const tid = (p, id) => p.getByTestId(id);
async function ctx() { const c = await browser.newContext(); return [c, await c.newPage()]; }
async function login(p, who, pw = PW[who]) {
  await p.goto(`${B}/login`);
  await tid(p, "b-login-account").fill(who);
  await tid(p, "b-login-password").fill(pw);
  await tid(p, "b-login-submit").click();
}
async function as(who) { const [c, p] = await ctx(); await login(p, who); await p.waitForURL(`${B}/tickets`); return [c, p]; }
const text = (l) => l.textContent();
const ids = (p) => tid(p, "b-ticket-row").evaluateAll((e) => e.map((x) => x.dataset.ticketId));
let n = 0; const ok = (m) => console.log(`  ok ${++n} ${m}`);

try {
  // B-01
  reset();
  { const [c, p] = await ctx();
    for (const r of ["/tickets", "/tickets/new", "/tickets/desk-check", "/"]) { await p.goto(B + r); await p.waitForURL(`${B}/login`); }
    await login(p, "alice", "nope"); await tid(p, "b-login-error").waitFor();
    assert.equal(await text(tid(p, "b-login-error")), "Invalid sign-in");
    assert.equal(await tid(p, "b-current-account").count(), 0); assert.equal(p.url(), `${B}/login`);
    await login(p, "alice"); await p.waitForURL(`${B}/tickets`);
    assert.equal(await text(tid(p, "b-current-account")), "alice"); assert.equal(await text(tid(p, "b-current-role")), "requester");
    assert.equal(await text(tid(p, "b-filter-summary")), "Status: all");
    const rows = tid(p, "b-ticket-row"); await rows.first().waitFor(); assert.equal(await rows.count(), 1);
    assert.equal(await rows.first().getAttribute("data-ticket-id"), "desk-check");
    assert.equal(await text(rows.first().getByTestId("b-ticket-link")), "Desk setup question");
    assert.equal(await rows.first().getByTestId("b-ticket-link").getAttribute("href"), "/tickets/desk-check");
    assert.equal(await text(rows.first().getByTestId("b-ticket-assignee")), "unassigned");
    assert.equal(await text(rows.first().getByTestId("b-ticket-message-count")), "0");
    await tid(p, "b-logout").click(); await p.waitForURL(`${B}/login`);
    await p.goto(`${B}/tickets`); await p.waitForURL(`${B}/login`); await c.close(); }
  { const [c, p] = await as("bob"); await p.goto(`${B}/tickets/display-check`);
    await tid(p, "b-message-row").waitFor();
    assert.equal(await text(tid(p, "b-message-content")), "I am checking the display.");
    assert.equal(await text(tid(p, "b-message-author")), "sam");
    assert.equal(await text(tid(p, "b-ticket-priority")), "urgent"); await c.close(); }
  { const [c, p] = await as("sam");
    await tid(p, "b-ticket-row").first().waitFor();
    assert.deepEqual(await ids(p), ["display-check", "desk-check"]);
    assert.equal(await tid(p, "b-new-ticket").count(), 0); assert.equal(await text(tid(p, "b-current-role")), "staff");
    await c.close(); }
  ok("B-01");

  // B-02
  { const [c, p] = await as("alice");
    await tid(p, "b-new-ticket").click(); await p.waitForURL(`${B}/tickets/new`);
    assert.equal(await tid(p, "b-ticket-subject").inputValue(), "");
    assert.equal(await tid(p, "b-ticket-subject").getAttribute("type"), "text");
    assert.equal(await tid(p, "b-ticket-priority-input").inputValue(), "normal");
    await tid(p, "b-ticket-subject").fill("  Cable request  ");
    await tid(p, "b-ticket-description").fill("Desk one\nNeeds cable & adapter");
    await tid(p, "b-ticket-priority-input").selectOption("urgent");
    await tid(p, "b-ticket-submit").click();
    await p.waitForURL(/\/tickets\/t-/); const id = p.url().split("/").pop();
    for (let i = 0; i < 2; i++) {
      const d = tid(p, "b-ticket-detail"); await d.waitFor();
      assert.equal(await d.getAttribute("data-ticket-id"), id);
      assert.equal(await text(d.getByTestId("b-ticket-heading")), "Cable request");
      assert.equal(await text(d.getByTestId("b-ticket-content")), "Desk one\nNeeds cable & adapter");
      assert.equal(await text(d.getByTestId("b-ticket-priority")), "urgent");
      assert.equal(await text(d.getByTestId("b-ticket-assignee")), "unassigned");
      assert.equal(await text(tid(p, "b-message-empty")), "No messages");
      await p.reload();
    }
    await p.goto(`${B}/tickets/new`); await tid(p, "b-ticket-subject").fill("Default priority");
    await tid(p, "b-ticket-description").fill("d"); await tid(p, "b-ticket-submit").click();
    await p.waitForURL(/\/tickets\/t-/); await p.reload(); await tid(p, "b-ticket-priority").waitFor();
    assert.equal(await text(tid(p, "b-ticket-priority")), "normal");
    await c.close();
    const [c2, p2] = await as("sam"); await tid(p2, "b-ticket-row").first().waitFor();
    assert.equal((await ids(p2))[1], id); await c2.close(); }
  ok("B-02");

  // B-03
  { const [c, p] = await as("sam"); await p.goto(`${B}/tickets/desk-check`);
    await tid(p, "b-ticket-claim").waitFor();
    assert.equal(await tid(p, "b-ticket-resolve").count() + await tid(p, "b-ticket-reopen").count(), 0);
    await tid(p, "b-ticket-claim").click(); await tid(p, "b-ticket-resolve").waitFor();
    assert.equal(await text(tid(p, "b-ticket-status")), "in-progress"); assert.equal(await tid(p, "b-ticket-claim").count(), 0);
    await tid(p, "b-message-body").fill("Checking the local checklist."); await tid(p, "b-message-submit").click();
    await tid(p, "b-message-row").first().waitFor(); assert.equal(await tid(p, "b-message-body").inputValue(), "");
    const [c2, p2] = await as("alice"); await p2.goto(`${B}/tickets/desk-check`);
    await tid(p2, "b-message-body").fill("Use checklist two\nThanks & regards"); await tid(p2, "b-message-submit").click();
    await tid(p2, "b-message-row").nth(1).waitFor();
    assert.deepEqual(await tid(p2, "b-message-author").allTextContents(), ["sam", "alice"]);
    assert.equal(await text(tid(p2, "b-message-row").nth(1).getByTestId("b-message-content")), "Use checklist two\nThanks & regards");
    assert.equal(await tid(p2, "b-ticket-claim").count() + await tid(p2, "b-ticket-resolve").count(), 0);
    await p.goto(`${B}/tickets`);
    const cnt = p.locator('[data-ticket-id="desk-check"] [data-testid="b-ticket-message-count"]');
    await cnt.waitFor(); assert.equal(await text(cnt), "2");
    await c.close(); await c2.close(); }
  ok("B-03");

  // B-04
  { const [c, p] = await as("sam"); await p.goto(`${B}/tickets/display-check`);
    await tid(p, "b-ticket-resolve").click(); await tid(p, "b-ticket-resolve").waitFor({ state: "detached" });
    assert.equal(await text(tid(p, "b-ticket-status")), "resolved"); assert.equal(await tid(p, "b-message-row").count(), 1);
    for (const x of ["b-ticket-claim", "b-ticket-resolve", "b-ticket-reopen", "b-message-body", "b-message-submit"]) assert.equal(await tid(p, x).count(), 0, x);
    const [c2, p2] = await as("bob"); await p2.goto(`${B}/tickets/display-check`);
    await tid(p2, "b-ticket-reopen").waitFor(); assert.equal(await tid(p2, "b-message-body").count(), 0);
    await tid(p2, "b-ticket-reopen").click(); await tid(p2, "b-message-body").waitFor();
    assert.equal(await text(tid(p2, "b-ticket-status")), "open");
    assert.equal(await text(tid(p2, "b-ticket-assignee")), "unassigned"); assert.equal(await tid(p2, "b-ticket-reopen").count(), 0);
    await p.reload(); await tid(p, "b-ticket-claim").waitFor(); assert.equal(await tid(p, "b-ticket-resolve").count(), 0);
    await tid(p, "b-ticket-claim").click(); await tid(p, "b-ticket-resolve").click(); await tid(p, "b-ticket-resolve").waitFor({ state: "detached" });
    await p2.reload(); await tid(p2, "b-ticket-status").waitFor(); assert.equal(await text(tid(p2, "b-ticket-status")), "resolved");
    await c.close(); await c2.close(); }
  ok("B-04");

  // B-05
  { const [c, p] = await as("alice");
    for (const [r, m] of [["/tickets/display-check", "Ticket unavailable"], ["/tickets/missing-ticket", "Ticket unavailable"], ["/unknown-route", "Page not found"]]) {
      await p.goto(B + r);
      for (let i = 0; i < 2; i++) {
        await tid(p, "b-unavailable").waitFor(); assert.equal(await text(tid(p, "b-unavailable")), m);
        assert.equal(await tid(p, "b-ticket-detail").count() + await tid(p, "b-message-list").count(), 0); await p.reload();
      }
    }
    const [c2, p2] = await as("sam"); await p2.goto(`${B}/tickets/new`); await tid(p2, "b-unavailable").waitFor();
    assert.equal(await text(tid(p2, "b-unavailable")), "Action unavailable"); assert.equal(await tid(p2, "b-ticket-subject").count(), 0);
    await c.close(); await c2.close(); }
  ok("B-05");

  // B-06
  reset();
  { const [c, p] = await as("sam");
    for (const [s, want] of [["open", ["desk-check"]], ["in-progress", ["display-check"]], ["resolved", []], ["all", ["display-check", "desk-check"]]]) {
      await tid(p, "b-status-filter").selectOption(s); await tid(p, "b-filter-submit").click();
      await p.waitForURL(`${B}/tickets?status=${s}`); await p.reload(); await tid(p, "b-ticket-list").waitFor();
      assert.equal(await text(tid(p, "b-filter-summary")), `Status: ${s}`);
      assert.equal(await tid(p, "b-status-filter").inputValue(), s);
      assert.deepEqual(await ids(p), want);
      assert.equal(await tid(p, "b-ticket-empty").count(), want.length ? 0 : 1);
    }
    await c.close(); }
  ok("B-06");

  // B-07
  { const [c, p] = await as("alice");
    const count = async () => (await (await c.request.get(`${B}/api/tickets`)).json()).tickets.length;
    const base = await count();
    const tryCreate = async (subj, desc, expectOk) => {
      await p.goto(`${B}/tickets/new`); await tid(p, "b-ticket-subject").waitFor();
      await tid(p, "b-ticket-subject").fill(subj); await tid(p, "b-ticket-description").fill(desc);
      const vis = await tid(p, "b-ticket-subject").inputValue();
      await tid(p, "b-ticket-submit").click();
      if (expectOk) {
        await p.waitForURL(/\/tickets\/t-/); await p.reload(); await tid(p, "b-ticket-heading").waitFor();
        return [vis, await text(tid(p, "b-ticket-heading")), await text(tid(p, "b-ticket-content"))];
      }
      await tid(p, "b-form-error").waitFor(); assert.equal(await text(tid(p, "b-form-error")), "Check fields");
      assert.equal(await tid(p, "b-ticket-subject").inputValue(), vis); assert.equal(await tid(p, "b-ticket-description").inputValue(), desc);
      return [vis];
    };
    const x = (k) => "x".repeat(k);
    await tryCreate("", "ok", false); await tryCreate("s", "", false); await tryCreate("s", "  \n\t ", false);
    await tryCreate(x(81), "ok", false); await tryCreate("s", x(2001), false);
    let r = await tryCreate("\r\n", "ok", false); assert.equal(r[0], "");
    r = await tryCreate(x(40) + "\r\n" + x(41), "ok", false); assert.equal(r[0].length, 81);
    await tryCreate("🙂".repeat(81), "ok", false);
    assert.equal(await count(), base);
    r = await tryCreate("first\r\nsecond", "ok", true); assert.equal(r[0], "firstsecond"); assert.equal(r[1], "firstsecond");
    r = await tryCreate(x(40) + "\r\n" + x(40), "ok", true); assert.equal(r[0].length, 80); assert.equal(r[1], x(80));
    r = await tryCreate(x(80), x(2000), true); assert.equal(r[1].length, 80); assert.equal(r[2].length, 2000);
    r = await tryCreate("🙂".repeat(80), "ok", true); assert.equal(r[1], "🙂".repeat(80));
    r = await tryCreate("Unicode", "  Café & planning\r\n끝  ", true); assert.equal(r[2], "  Café & planning\n끝  ");
    await p.goto(`${B}/tickets/desk-check`);
    for (const body of ["", " \n\t ", x(1001)]) {
      await tid(p, "b-message-body").fill(body); await tid(p, "b-message-submit").click(); await tid(p, "b-form-error").waitFor();
      assert.equal(await tid(p, "b-message-body").inputValue(), body); assert.equal(await tid(p, "b-message-row").count(), 0);
    }
    await tid(p, "b-message-body").fill(x(1000)); await tid(p, "b-message-submit").click(); await tid(p, "b-message-row").waitFor();
    assert.equal(await tid(p, "b-form-error").count(), 0);
    await p.reload(); await tid(p, "b-message-content").waitFor(); assert.equal((await text(tid(p, "b-message-content"))).length, 1000);
    await c.close(); }
  ok("B-07");

  // B-08
  reset();
  { const [c, p] = await as("alice"); await p.goto(`${B}/tickets/new`);
    await tid(p, "b-ticket-subject").fill("Restart marker"); await tid(p, "b-ticket-description").fill("Persistent support request");
    await tid(p, "b-ticket-priority-input").selectOption("urgent"); await tid(p, "b-ticket-submit").click();
    await p.waitForURL(/\/tickets\/t-/); const id = p.url().split("/").pop(); await c.close();
    const [c2, p2] = await as("sam"); await p2.goto(`${B}/tickets/${id}`);
    await tid(p2, "b-ticket-claim").click(); await tid(p2, "b-message-body").fill("Persistent response");
    await tid(p2, "b-message-submit").click(); await tid(p2, "b-message-row").waitFor();
    await tid(p2, "b-ticket-resolve").click(); await tid(p2, "b-ticket-resolve").waitFor({ state: "detached" }); await c2.close();
    stop(); start();
    const [c3, p3] = await as("alice"); await p3.goto(`${B}/tickets/${id}`); await tid(p3, "b-ticket-reopen").waitFor();
    assert.equal(await text(tid(p3, "b-ticket-status")), "resolved"); assert.equal(await text(tid(p3, "b-ticket-assignee")), "sam");
    assert.equal(await text(tid(p3, "b-message-content")), "Persistent response"); await c3.close(); }
  ok("B-08");
  console.log("E2E PASSED");
} finally {
  await browser.close();
  stop();
}
