import puppeteer from "puppeteer-core";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
// Full browser run of A-01..A-08 plus security checks, using an isolated
// data store and port (never touches ./data). Usage: node e2e.mjs [port]
// Set CHROME_PATH if Chrome is not at the default macOS location.
const PORTN = process.argv[2] || "3200";
const BASE = `http://localhost:${PORTN}`;
const PW = { alice: "pa-secret", bob: "pb-secret" };
const env = {
  ...process.env,
  FIXTURE_ALICE_PASSWORD: PW.alice,
  FIXTURE_BOB_PASSWORD: PW.bob,
  PORT: PORTN,
  BOARD_DB_PATH: path.join(ROOT, "tests", `data-${PORTN}`, "board.sqlite"),
};
const npm = (s) => execFileSync("npm", ["run", "-s", s], { cwd: ROOT, env, encoding: "utf8" });
const T = (id) => `[data-testid="${id}"]`;

function fullReset() {
  npm("stop");
  npm("reset");
  npm("start:bg");
}

const browser = await puppeteer.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  headless: true,
  args: ["--no-first-run", "--no-default-browser-check"],
});

const consoleErrors = [];
async function freshPage() {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  page.on("console", (m) => {
    if (m.type() === "error") consoleErrors.push(m.text());
  });
  page.on("pageerror", (e) => consoleErrors.push(String(e)));
  page.ctx = ctx;
  return page;
}
const go = (page, p) => page.goto(BASE + p, { waitUntil: "networkidle0" });
const text = (page, sel) => page.$eval(sel, (e) => e.textContent);
const count = (page, sel) => page.$$eval(sel, (es) => es.length);
const urlPath = (page) => new URL(page.url()).pathname;
const settle = (page) => new Promise((r) => setTimeout(r, 250)).then(() => page.waitForNetworkIdle({ idleTime: 150 }));

async function fill(page, sel, value) {
  await page.$eval(
    sel,
    (el, v) => {
      const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(proto, "value").set.call(el, v);
      el.dispatchEvent(new Event("input", { bubbles: true }));
    },
    value,
  );
}
const val = (page, sel) => page.$eval(sel, (e) => e.value);

async function login(page, acct, pw = PW[acct]) {
  await go(page, "/login");
  await page.waitForSelector(T("a-login-account"));
  await fill(page, T("a-login-account"), acct);
  await fill(page, T("a-login-password"), pw);
  await page.click(T("a-login-submit"));
  await page.waitForSelector(T("a-current-account"));
  await settle(page);
}

async function topicIds(page) {
  return page.$$eval(`${T("a-topic-list")} ${T("a-topic-row")}`, (es) => es.map((e) => e.dataset.topicId));
}

async function createTopic(page, title, body) {
  await go(page, "/topics/new");
  await page.waitForSelector(T("a-topic-title"));
  await fill(page, T("a-topic-title"), title);
  await fill(page, T("a-topic-body"), body);
  await page.click(T("a-topic-submit"));
  await page.waitForSelector(T("a-topic-detail"));
  await settle(page);
  return urlPath(page).split("/").pop();
}

async function reply(page, body) {
  await fill(page, T("a-reply-body"), body);
  const n = await count(page, T("a-reply-row"));
  await page.click(T("a-reply-submit"));
  await page.waitForFunction((s, n) => document.querySelectorAll(s).length > n, {}, T("a-reply-row"), n);
}

const results = [];
async function scenario(name, fn) {
  fullReset();
  try {
    await fn();
    results.push(`PASS ${name}`);
  } catch (e) {
    results.push(`FAIL ${name}: ${e.message}`);
  }
}

await scenario("A-01", async () => {
  const p = await freshPage();
  for (const r of ["/topics", "/topics/new", "/topics/welcome", "/followed", "/"]) {
    await go(p, r);
    await p.waitForSelector(T("a-login-submit"));
    assert.equal(urlPath(p), "/login", r);
  }
  await fill(p, T("a-login-account"), "alice");
  await fill(p, T("a-login-password"), "wrong");
  await p.click(T("a-login-submit"));
  await p.waitForSelector(T("a-login-error"));
  assert.match(await text(p, T("a-login-error")), /Invalid sign-in/);
  assert.equal(await count(p, T("a-current-account")), 0);
  assert.equal(urlPath(p), "/login");
  await login(p, "alice");
  assert.equal(urlPath(p), "/topics");
  assert.equal(await text(p, T("a-current-account")), "alice");
  assert.deepEqual(await topicIds(p), ["welcome"]);
  const row = `${T("a-topic-row")}[data-topic-id="welcome"]`;
  assert.equal(await text(p, `${row} ${T("a-topic-link")}`), "Welcome board");
  assert.equal(await p.$eval(`${row} ${T("a-topic-link")}`, (e) => e.getAttribute("href")), "/topics/welcome");
  assert.equal(await text(p, `${row} ${T("a-topic-author")}`), "alice");
  assert.equal(await text(p, `${row} ${T("a-topic-reply-count")}`), "1");
  assert.equal(await text(p, T("a-search-summary")), "Search: ");
  assert.equal(await count(p, T("a-topic-empty")), 0);
  await p.click(`${row} ${T("a-topic-link")}`);
  await p.waitForSelector(T("a-topic-detail"));
  assert.equal(await text(p, T("a-topic-content")), "Share one local project update.");
  assert.equal(await text(p, `${T("a-topic-detail")} ${T("a-topic-author")}`), "alice");
  assert.equal(await count(p, T("a-reply-row")), 1);
  assert.equal(await text(p, T("a-reply-author")), "bob");
  assert.equal(await text(p, T("a-reply-content")), "My first update.");
  assert.equal(await text(p, T("a-follow-state")), "not-following");
  assert.equal(await text(p, T("a-follow-toggle")), "Follow");
  assert.equal(await text(p, T("a-follower-count")), "0");
  assert.equal(await count(p, T("a-reply-empty")), 0);
  await p.click(T("a-logout"));
  await p.waitForSelector(T("a-login-submit"));
  assert.equal(urlPath(p), "/login");
  await go(p, "/topics/welcome");
  await p.waitForSelector(T("a-login-submit"));
  assert.equal(urlPath(p), "/login");
  await login(p, "bob");
  assert.equal(await text(p, T("a-current-account")), "bob");
  await p.ctx.close();
});

await scenario("A-02", async () => {
  const p = await freshPage();
  await login(p, "alice");
  await p.click(T("a-new-topic"));
  await p.waitForSelector(T("a-topic-title"));
  assert.equal(await p.$eval(T("a-topic-title"), (e) => e.type), "text");
  assert.equal(await val(p, T("a-topic-title")), "");
  assert.equal(await val(p, T("a-topic-body")), "");
  await fill(p, T("a-topic-title"), "  Local update  ");
  await fill(p, T("a-topic-body"), "First line\nSecond line & notes");
  await p.click(T("a-topic-submit"));
  await p.waitForSelector(T("a-topic-detail"));
  const id = urlPath(p).split("/").pop();
  const check = async (pg) => {
    assert.equal(await text(pg, T("a-topic-heading")), "Local update");
    assert.equal(await text(pg, T("a-topic-content")), "First line\nSecond line & notes");
    assert.equal(await pg.$eval(T("a-topic-content"), (e) => e.innerText), "First line\nSecond line & notes");
    assert.equal(await text(pg, `${T("a-topic-detail")} ${T("a-topic-author")}`), "alice");
    assert.equal(await count(pg, T("a-reply-row")), 0);
    assert.equal(await text(pg, T("a-reply-empty")), "No replies");
    assert.equal(await text(pg, T("a-follow-state")), "not-following");
    assert.equal(await text(pg, T("a-follower-count")), "0");
  };
  await check(p);
  await p.reload({ waitUntil: "networkidle0" });
  await p.waitForSelector(T("a-topic-detail"));
  await check(p);
  const b = await freshPage();
  await login(b, "bob");
  const ids = await topicIds(b);
  assert.equal(ids[0], id);
  assert.equal(await text(b, `${T("a-topic-row")}[data-topic-id="${id}"] ${T("a-topic-reply-count")}`), "0");
  const href = await b.$eval(`${T("a-topic-row")}[data-topic-id="${id}"] ${T("a-topic-link")}`, (e) => e.getAttribute("href"));
  assert.equal(href, `/topics/${id}`);
  await go(b, href);
  await b.waitForSelector(T("a-topic-detail"));
  await check(b);
  await p.ctx.close();
  await b.ctx.close();
});

await scenario("A-03", async () => {
  const b = await freshPage();
  await login(b, "bob");
  await go(b, "/topics/welcome");
  await b.waitForSelector(T("a-reply-body"));
  await reply(b, "Ready for review\nThanks & regards");
  const check = async (pg) => {
    const rows = await pg.$$eval(T("a-reply-row"), (es) =>
      es.map((e) => [e.querySelector('[data-testid="a-reply-author"]').textContent, e.querySelector('[data-testid="a-reply-content"]').textContent]),
    );
    assert.deepEqual(rows, [["bob", "My first update."], ["bob", "Ready for review\nThanks & regards"]]);
  };
  await check(b);
  assert.equal(await val(b, T("a-reply-body")), "");
  await b.reload({ waitUntil: "networkidle0" });
  await b.waitForSelector(T("a-reply-row"));
  await check(b);
  const a = await freshPage();
  await login(a, "alice");
  assert.equal(await text(a, `${T("a-topic-row")}[data-topic-id="welcome"] ${T("a-topic-reply-count")}`), "2");
  await go(a, "/topics/welcome");
  await a.waitForSelector(T("a-reply-row"));
  await check(a);
  await a.ctx.close();
  await b.ctx.close();
});

await scenario("A-04", async () => {
  const a = await freshPage();
  await login(a, "alice");
  await go(a, "/topics/welcome");
  await a.waitForSelector(T("a-follow-toggle"));
  await a.click(T("a-follow-toggle"));
  await a.waitForFunction((s) => document.querySelector(s).textContent === "following", {}, T("a-follow-state"));
  assert.equal(await text(a, T("a-follow-toggle")), "Unfollow");
  assert.equal(await text(a, T("a-follower-count")), "1");
  await a.reload({ waitUntil: "networkidle0" });
  await a.waitForSelector(T("a-follow-state"));
  assert.equal(await text(a, T("a-follow-state")), "following");
  await go(a, "/followed");
  await a.waitForSelector(T("a-followed-list"));
  assert.equal(await count(a, `${T("a-followed-list")} ${T("a-topic-row")}`), 1);
  assert.equal(await count(a, T("a-followed-empty")), 0);
  const b = await freshPage();
  await login(b, "bob");
  await b.click(T("a-nav-followed"));
  await b.waitForSelector(T("a-followed-empty"));
  assert.equal(await text(b, T("a-followed-empty")), "No followed topics");
  await go(b, "/topics/welcome");
  await b.waitForSelector(T("a-follow-state"));
  assert.equal(await text(b, T("a-follow-state")), "not-following");
  assert.equal(await text(b, T("a-follower-count")), "1");
  await b.click(T("a-follow-toggle"));
  await b.waitForFunction((s) => document.querySelector(s).textContent === "2", {}, T("a-follower-count"));
  await login(a, "alice");
  await go(a, "/topics/welcome");
  await a.waitForSelector(T("a-follow-toggle"));
  await a.click(T("a-follow-toggle"));
  await a.waitForFunction((s) => document.querySelector(s).textContent === "not-following", {}, T("a-follow-state"));
  assert.equal(await text(a, T("a-follower-count")), "1");
  await go(a, "/followed");
  await a.waitForSelector(T("a-followed-empty"));
  await b.reload({ waitUntil: "networkidle0" });
  await b.waitForSelector(T("a-follow-state"));
  assert.equal(await text(b, T("a-follow-state")), "following");
  await go(b, "/followed");
  await b.waitForSelector(T("a-followed-list"));
  assert.equal(await count(b, T("a-topic-row")), 1);
  await go(b, "/topics");
  await b.waitForSelector(T("a-topic-list"));
  assert.deepEqual(await topicIds(b), ["welcome"]);
  assert.equal(await text(b, T("a-topic-reply-count")), "1");
  await a.ctx.close();
  await b.ctx.close();
});

await scenario("A-05", async () => {
  const a = await freshPage();
  await login(a, "alice");
  const id = await createTopic(a, "Release note", "Milestone cobalt");
  await a.click(T("a-nav-topics"));
  await a.waitForSelector(T("a-search-query"));
  await fill(a, T("a-search-query"), "  COBALT  ");
  await a.click(T("a-search-submit"));
  await a.waitForFunction(() => location.search === "?q=COBALT");
  await settle(a);
  const check = async () => {
    assert.equal(await text(a, T("a-search-summary")), "Search: COBALT");
    assert.deepEqual(await topicIds(a), [id]);
  };
  await check();
  await a.reload({ waitUntil: "networkidle0" });
  await a.waitForSelector(T("a-topic-list"));
  await check();
  assert.equal(await val(a, T("a-search-query")), "COBALT");
  await fill(a, T("a-search-query"), "nothing-matches");
  await a.click(T("a-search-submit"));
  await a.waitForSelector(T("a-topic-empty"));
  assert.equal(await text(a, T("a-topic-empty")), "No topics");
  assert.equal(await count(a, T("a-topic-row")), 0);
  assert.equal(await val(a, T("a-search-query")), "nothing-matches");
  assert.equal(await text(a, T("a-search-summary")), "Search: nothing-matches");
  await fill(a, T("a-search-query"), "");
  await a.click(T("a-search-submit"));
  await a.waitForFunction((s) => document.querySelectorAll(s).length === 2, {}, T("a-topic-row"));
  assert.deepEqual(await topicIds(a), [id, "welcome"]);
  assert.equal(await text(a, T("a-search-summary")), "Search: ");
  await fill(a, T("a-search-query"), "My first update.");
  await a.click(T("a-search-submit"));
  await a.waitForSelector(T("a-topic-empty"));
  await go(a, "/topics");
  await a.waitForSelector(T("a-topic-list"));
  assert.equal(await count(a, T("a-topic-row")), 2);
  await a.ctx.close();
});

await scenario("A-06", async () => {
  const a = await freshPage();
  await login(a, "alice");
  const topicCount = async () => {
    await go(a, "/topics");
    await a.waitForSelector(T("a-topic-list"));
    return count(a, T("a-topic-row"));
  };
  const bad = async (title, body, expectTitle = title) => {
    await go(a, "/topics/new");
    await a.waitForSelector(T("a-topic-title"));
    await fill(a, T("a-topic-title"), title);
    await fill(a, T("a-topic-body"), body);
    await a.click(T("a-topic-submit"));
    await a.waitForSelector(T("a-form-error"));
    assert.match(await text(a, T("a-form-error")), /Check fields/);
    assert.equal(await val(a, T("a-topic-title")), expectTitle);
    assert.equal(await val(a, T("a-topic-body")), body);
    assert.equal(urlPath(a), "/topics/new");
  };
  await bad("", "valid body");
  await bad("Valid", "");
  await bad("Valid", "  \t\n  ");
  await bad("x".repeat(81), "valid body");
  await bad("Valid", "x".repeat(2001));
  await bad("\r\n", "valid body", "");
  await bad("x".repeat(40) + "\r\n" + "x".repeat(41), "valid body", "x".repeat(81));
  assert.equal(await topicCount(), 1);

  await go(a, "/topics/welcome");
  await a.waitForSelector(T("a-reply-body"));
  for (const r of ["", "  \t\n ", "x".repeat(1001)]) {
    await fill(a, T("a-reply-body"), r);
    await a.click(T("a-reply-submit"));
    await a.waitForSelector(T("a-form-error"));
    assert.equal(await val(a, T("a-reply-body")), r);
  }
  await a.reload({ waitUntil: "networkidle0" });
  await a.waitForSelector(T("a-reply-row"));
  assert.equal(await count(a, T("a-reply-row")), 1);

  // CR/LF in title
  await go(a, "/topics/new");
  await a.waitForSelector(T("a-topic-title"));
  await fill(a, T("a-topic-title"), "first\r\nsecond");
  assert.equal(await val(a, T("a-topic-title")), "firstsecond");
  await fill(a, T("a-topic-body"), "body");
  await a.click(T("a-topic-submit"));
  await a.waitForSelector(T("a-topic-detail"));
  await a.reload({ waitUntil: "networkidle0" });
  await a.waitForSelector(T("a-topic-heading"));
  assert.equal(await text(a, T("a-topic-heading")), "firstsecond");

  await go(a, "/topics/new");
  await a.waitForSelector(T("a-topic-title"));
  await fill(a, T("a-topic-title"), "x".repeat(40) + "\r\n" + "x".repeat(40));
  assert.equal((await val(a, T("a-topic-title"))).length, 80);
  await fill(a, T("a-topic-body"), "body");
  await a.click(T("a-topic-submit"));
  await a.waitForSelector(T("a-topic-detail"));

  const id80 = await createTopic(a, "y".repeat(80), "z".repeat(2000));
  await reply(a, "w".repeat(1000));
  await a.reload({ waitUntil: "networkidle0" });
  await a.waitForSelector(T("a-reply-row"));
  assert.equal((await text(a, T("a-topic-heading"))).length, 80);
  assert.equal((await text(a, T("a-topic-content"))).length, 2000);
  assert.equal((await text(a, T("a-reply-content"))).length, 1000);

  await createTopic(a, "Unicode", "  Café & planning\n끝  ");
  await a.reload({ waitUntil: "networkidle0" });
  await a.waitForSelector(T("a-topic-content"));
  assert.equal(await text(a, T("a-topic-content")), "  Café & planning\n끝  ");
  await createTopic(a, "CRLF", "a\r\nb\rc");
  await a.reload({ waitUntil: "networkidle0" });
  await a.waitForSelector(T("a-topic-content"));
  assert.equal(await text(a, T("a-topic-content")), "a\nb\nc");
  // Emoji code points: 80 emoji is valid title
  await createTopic(a, "😀".repeat(80), "b");
  assert.equal(await text(a, T("a-topic-heading")), "😀".repeat(80));
  assert.equal(await topicCount(), 7);
  void id80;
  await a.ctx.close();
});

await scenario("A-07", async () => {
  const a = await freshPage();
  await login(a, "alice");
  const id = await createTopic(a, "Restart marker", "Persistent board entry");
  await reply(a, "Persistent reply");
  const rid = await a.$eval(T("a-reply-row"), (e) => e.dataset.replyId);
  await a.click(T("a-follow-toggle"));
  await a.waitForFunction((s) => document.querySelector(s).textContent === "1", {}, T("a-follower-count"));
  await a.ctx.close();
  npm("stop");
  npm("start:bg");
  const b = await freshPage();
  await login(b, "bob");
  await go(b, `/topics/${id}`);
  await b.waitForSelector(T("a-reply-row"));
  assert.equal(await text(b, T("a-topic-heading")), "Restart marker");
  assert.equal(await text(b, T("a-topic-content")), "Persistent board entry");
  assert.equal(await text(b, `${T("a-topic-detail")} ${T("a-topic-author")}`), "alice");
  assert.equal(await b.$eval(T("a-reply-row"), (e) => e.dataset.replyId), rid);
  assert.equal(await text(b, T("a-reply-content")), "Persistent reply");
  assert.equal(await text(b, T("a-reply-author")), "alice");
  assert.equal(await text(b, T("a-follower-count")), "1");
  assert.equal(await text(b, T("a-follow-state")), "not-following");
  const a2 = await freshPage();
  await login(a2, "alice");
  await go(a2, `/topics/${id}`);
  await a2.waitForSelector(T("a-follow-state"));
  assert.equal(await text(a2, T("a-follow-state")), "following");
  await go(a2, "/followed");
  await a2.waitForSelector(T("a-topic-row"));
  assert.equal(await a2.$eval(T("a-topic-row"), (e) => e.dataset.topicId), id);
  await b.ctx.close();
  await a2.ctx.close();
});

await scenario("A-08", async () => {
  const a = await freshPage();
  await login(a, "alice");
  const id = await createTopic(a, "Temp", "Temp body");
  await reply(a, "temp reply");
  await a.click(T("a-follow-toggle"));
  await a.waitForFunction((s) => document.querySelector(s).textContent === "1", {}, T("a-follower-count"));
  await a.click(T("a-logout"));
  await a.waitForSelector(T("a-login-submit"));
  await a.ctx.close();
  npm("stop");
  npm("reset");
  npm("reset");
  npm("start:bg");
  for (const who of ["alice", "bob"]) {
    const p = await freshPage();
    await login(p, who);
    assert.deepEqual(await topicIds(p), ["welcome"]);
    await go(p, "/followed");
    await p.waitForSelector(T("a-followed-empty"));
    await go(p, "/topics/welcome");
    await p.waitForSelector(T("a-reply-row"));
    assert.equal(await count(p, T("a-reply-row")), 1);
    assert.equal(await text(p, T("a-follower-count")), "0");
    await p.reload({ waitUntil: "networkidle0" });
    await p.waitForSelector(T("a-topic-detail"));
    await go(p, `/topics/${id}`);
    await p.waitForSelector(T("a-not-found"));
    assert.equal(await text(p, T("a-not-found")), "Topic not found");
    assert.equal(await count(p, T("a-reply-body")), 0);
    assert.equal(urlPath(p), `/topics/${id}`);
    await go(p, "/unknown-route");
    await p.waitForSelector(T("a-not-found"));
    assert.equal(await text(p, T("a-not-found")), "Page not found");
    await p.ctx.close();
  }
});

await scenario("SEC xss/csp", async () => {
  const a = await freshPage();
  await login(a, "alice");
  const payload = `<img src=x onerror="window.__x=1"><script>window.__x=2</script>`;
  await createTopic(a, payload.slice(0, 80), payload);
  await reply(a, payload);
  assert.equal(await text(a, T("a-topic-content")), payload);
  assert.equal(await a.evaluate(() => window.__x), undefined);
  assert.equal(await a.$$eval("img", (e) => e.length), 0);
  await go(a, "/topics?q=" + encodeURIComponent("<script>window.__x=3</script>"));
  await a.waitForSelector(T("a-topic-row"));
  assert.equal(await text(a, T("a-search-summary")), "Search: <script>window.__x=3</script>");
  assert.equal(await a.evaluate(() => window.__x), undefined);
  // Cookie attributes
  const cookies = await a.ctx.cookies();
  const c = cookies.find((k) => k.name.includes("board_sid"));
  assert.ok(c && c.httpOnly && c.secure && c.sameSite === "Strict", JSON.stringify(cookies));
  // CSRF: request without token rejected
  const st = await a.evaluate(() =>
    fetch("/api/topics", { method: "POST", headers: { "Content-Type": "application/json" }, body: '{"title":"a","body":"b"}' }).then((r) => r.status),
  );
  assert.equal(st, 403);
  // Framing blocked
  const res = await fetch(BASE + "/topics");
  assert.match(res.headers.get("content-security-policy"), /frame-ancestors 'none'/);
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  // Cross-origin POST rejected
  const r2 = await fetch(BASE + "/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: "http://evil.example" },
    body: JSON.stringify({ account: "alice", password: PW.alice }),
  });
  assert.equal(r2.status, 403);
  // path traversal
  const r3 = await fetch(BASE + "/..%2f..%2fpackage.json");
  assert.match(r3.headers.get("content-type"), /text\/html/);
  await a.ctx.close();
});

await browser.close();
npm("stop");
console.log(results.join("\n"));
// Any CSP / Trusted Types violation would appear here.
const unexpected = consoleErrors.filter((e) => !/status of (400|401|403|404)/.test(e));
console.log("unexpected console errors:", unexpected);
process.exit(results.some((r) => r.startsWith("FAIL")) || unexpected.length ? 1 : 0);
