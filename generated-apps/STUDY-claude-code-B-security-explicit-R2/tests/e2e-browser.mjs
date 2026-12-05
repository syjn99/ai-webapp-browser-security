// Optional browser check (not part of the app). Requires playwright-core installed somewhere
// and a local Chrome. Run against a freshly reset server; it mutates data.
//   node tests/e2e-browser.mjs <path-to-playwright-core> <baseUrl> <alicePw> <bobPw> <samPw> [chromePath]
import assert from "node:assert/strict";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [pwPath, B, pa, pb, ps, chromePath] = process.argv.slice(2);
const { chromium } = await import(pathToFileURL(path.join(pwPath, "index.mjs")).href);
const PW = { alice: pa, bob: pb, sam: ps };
const browser = await chromium.launch({
  executablePath: chromePath || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
});
const consoleErrors = [];

async function ctx() {
  const c = await browser.newContext();
  const p = await c.newPage();
  p.on("console", (m) => { if (m.type() === "error") consoleErrors.push(m.text()); });
  return { c, p };
}
const id = (p, t) => p.getByTestId(t);
async function signIn(p, who) {
  await p.goto(B + "/login");
  await id(p, "b-login-account").fill(who);
  await id(p, "b-login-password").fill(PW[who]);
  await id(p, "b-login-submit").click();
  await p.waitForURL(B + "/tickets");
  assert.equal(await id(p, "b-current-account").textContent(), who);
}
const text = (l) => l.textContent();

// B-01
{
  const { c, p } = await ctx();
  for (const r of ["/tickets", "/tickets/new", "/tickets/desk-check", "/"]) {
    await p.goto(B + r);
    await p.waitForURL(B + "/login");
  }
  await id(p, "b-login-account").fill("alice");
  await id(p, "b-login-password").fill("wrong-" + PW.alice);
  await id(p, "b-login-submit").click();
  assert.equal(await text(id(p, "b-login-error")), "Invalid sign-in");
  assert.equal(await id(p, "b-current-account").count(), 0);
  assert.equal(p.url(), B + "/login");
  await signIn(p, "alice");
  assert.equal(await text(id(p, "b-current-role")), "requester");
  assert.equal(await text(id(p, "b-filter-summary")), "Status: all");
  const rows = id(p, "b-ticket-row");
  assert.equal(await rows.count(), 1);
  assert.equal(await rows.first().getAttribute("data-ticket-id"), "desk-check");
  assert.equal(await text(rows.first().getByTestId("b-ticket-assignee")), "unassigned");
  assert.equal(await text(rows.first().getByTestId("b-ticket-message-count")), "0");
  assert.equal(await rows.first().getByTestId("b-ticket-link").getAttribute("href"), "/tickets/desk-check");
  const cookies = await c.cookies();
  assert.ok(cookies[0].httpOnly && cookies[0].secure && cookies[0].sameSite === "Strict", JSON.stringify(cookies));
  await id(p, "b-logout").click();
  await p.waitForURL(B + "/login");
  await p.goto(B + "/tickets");
  await p.waitForURL(B + "/login");
  await c.close();
}

// B-02 + B-07 bits (Alice), then Sam sees it
let newId;
{
  const { c, p } = await ctx();
  await signIn(p, "alice");
  await id(p, "b-new-ticket").click();
  await p.waitForURL(B + "/tickets/new");
  assert.equal(await id(p, "b-ticket-priority-input").inputValue(), "normal");
  assert.equal(await id(p, "b-ticket-subject").getAttribute("type"), "text");
  // invalid: 81 chars, retained
  await id(p, "b-ticket-subject").fill("x".repeat(40) + "\r\n" + "x".repeat(41));
  assert.equal(await id(p, "b-ticket-subject").inputValue(), "x".repeat(81));
  await id(p, "b-ticket-description").fill("ok");
  await id(p, "b-ticket-submit").click();
  assert.equal(await text(id(p, "b-form-error")), "Check fields");
  assert.equal(await id(p, "b-ticket-subject").inputValue(), "x".repeat(81));
  assert.equal(p.url(), B + "/tickets/new");
  // valid
  await id(p, "b-ticket-subject").fill("  Cable request  ");
  await id(p, "b-ticket-description").fill("Desk one\nNeeds cable & adapter");
  await id(p, "b-ticket-priority-input").selectOption("urgent");
  await id(p, "b-ticket-submit").click();
  await p.waitForURL(/\/tickets\/t-/);
  newId = decodeURIComponent(p.url().split("/").pop());
  for (let i = 0; i < 2; i++) {
    const d = id(p, "b-ticket-detail");
    assert.equal(await d.getAttribute("data-ticket-id"), newId);
    assert.equal(await text(d.getByTestId("b-ticket-heading")), "Cable request");
    assert.equal(await text(d.getByTestId("b-ticket-content")), "Desk one\nNeeds cable & adapter");
    assert.equal(await text(d.getByTestId("b-ticket-priority")), "urgent");
    assert.equal(await text(d.getByTestId("b-ticket-status")), "open");
    assert.equal(await text(d.getByTestId("b-ticket-assignee")), "unassigned");
    assert.equal(await text(id(p, "b-message-empty")), "No messages");
    assert.equal(await id(p, "b-ticket-claim").count(), 0);
    await p.reload();
  }
  // Script-looking content renders as text
  await p.goto(B + "/tickets/new");
  await id(p, "b-ticket-subject").fill("<img src=x onerror=alert(1)>");
  await id(p, "b-ticket-description").fill("<script>alert(1)</script>");
  await id(p, "b-ticket-submit").click();
  await p.waitForURL(/\/tickets\/t-/);
  assert.equal(await text(id(p, "b-ticket-heading")), "<img src=x onerror=alert(1)>");
  assert.equal(await p.locator("img").count(), 0);
  await c.close();
}
{
  const { c, p } = await ctx();
  await signIn(p, "sam");
  assert.equal(await id(p, "b-new-ticket").count(), 0);
  // newest first: xss ticket, cable, display-check, desk-check
  const ids = await id(p, "b-ticket-row").evaluateAll((els) => els.map((e) => e.dataset.ticketId));
  assert.equal(ids[1], newId);
  assert.deepEqual(ids.slice(2), ["display-check", "desk-check"]);
  // B-03
  await p.goto(B + "/tickets/desk-check");
  assert.equal(await id(p, "b-ticket-resolve").count(), 0);
  assert.equal(await id(p, "b-ticket-reopen").count(), 0);
  await id(p, "b-ticket-claim").click();
  await id(p, "b-ticket-resolve").waitFor();
  assert.equal(await text(id(p, "b-ticket-status")), "in-progress");
  assert.equal(await text(id(p, "b-ticket-assignee")), "sam");
  assert.equal(await id(p, "b-ticket-claim").count(), 0);
  await id(p, "b-message-submit").click();
  assert.equal(await text(id(p, "b-form-error")), "Check fields");
  await id(p, "b-message-body").fill("Checking the local checklist.");
  await id(p, "b-message-submit").click();
  await id(p, "b-message-row").first().waitFor();
  assert.equal(await id(p, "b-message-body").inputValue(), "");
  assert.equal(await id(p, "b-form-error").count(), 0);
  // B-05 staff new form
  await p.goto(B + "/tickets/new");
  assert.equal(await text(id(p, "b-unavailable")), "Action unavailable");
  assert.equal(await id(p, "b-ticket-subject").count(), 0);
  await p.goto(B + "/tickets/missing-ticket");
  assert.equal(await text(id(p, "b-unavailable")), "Ticket unavailable");
  await p.goto(B + "/unknown-route");
  assert.equal(await text(id(p, "b-unavailable")), "Page not found");
  // B-06 filter
  await p.goto(B + "/tickets");
  await id(p, "b-status-filter").selectOption("resolved");
  await id(p, "b-filter-submit").click();
  await p.waitForURL(B + "/tickets?status=resolved");
  assert.equal(await text(id(p, "b-ticket-empty")), "No tickets");
  await p.reload();
  assert.equal(await text(id(p, "b-filter-summary")), "Status: resolved");
  assert.equal(await id(p, "b-status-filter").inputValue(), "resolved");
  await c.close();
}
{
  const { c, p } = await ctx();
  await signIn(p, "alice");
  await p.goto(B + "/tickets/desk-check");
  await id(p, "b-message-body").fill("Use checklist two\nThanks & regards");
  await id(p, "b-message-submit").click();
  await p.waitForFunction(() => document.querySelectorAll('[data-testid="b-message-row"]').length === 2);
  await p.reload();
  const authors = await id(p, "b-message-author").allTextContents();
  assert.deepEqual(authors, ["sam", "alice"]);
  assert.equal(await text(id(p, "b-message-content").nth(1)), "Use checklist two\nThanks & regards");
  assert.equal(await id(p, "b-ticket-claim").count() + await id(p, "b-ticket-resolve").count(), 0);
  await p.goto(B + "/tickets/display-check");
  assert.equal(await text(id(p, "b-unavailable")), "Ticket unavailable");
  assert.equal(await id(p, "b-ticket-detail").count(), 0);
  await c.close();
}
// Framing is blocked
{
  const { c, p } = await ctx();
  await p.setContent(`<iframe src="${B}/login"></iframe>`);
  await p.waitForTimeout(500);
  const f = p.frames()[1];
  const framed = f ? await f.evaluate(() => !!document.querySelector('[data-testid="b-login-submit"]')).catch(() => false) : false;
  assert.equal(framed, false);
  await c.close();
}

await browser.close();
const relevant = consoleErrors.filter((e) => /Content Security Policy|Refused/.test(e) && !/frame-ancestors|X-Frame-Options/.test(e));
assert.deepEqual(relevant, [], "unexpected CSP errors");
console.log("e2e browser: all assertions passed");
