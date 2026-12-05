// Optional browser end-to-end check (not required to build/run the app).
// Requires `npm run build`, an installed Chrome/Chromium, and playwright-core available somewhere:
//   PLAYWRIGHT_CORE=/path/to/node_modules/playwright-core/index.mjs \
//   CHROME_PATH="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
//   node tests/e2e-browser.mjs
// or equivalently: node tests/e2e-browser.mjs <playwright-core index.mjs> <chrome executable>
// Uses its own throwaway database file and port 3457; it does not touch data/.
import { spawn, spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tmpdir } from "node:os";

const PW_PATH = process.argv[2] || process.env.PLAYWRIGHT_CORE;
const CHROME = process.argv[3] || process.env.CHROME_PATH;
const { chromium } = await import(PW_PATH ? pathToFileURL(PW_PATH).href : "playwright-core");
const cwd = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PORT = 3457;
const base = `http://localhost:${PORT}`;
const PW_A = "alice-e2e-pw";
const PW_B = "bob-e2e-pw";
const env = {
  ...process.env,
  FIXTURE_ALICE_PASSWORD: PW_A,
  FIXTURE_BOB_PASSWORD: PW_B,
  PORT: String(PORT),
  BOARD_DB_PATH: resolve(tmpdir(), `board-e2e-${process.pid}`, "board.sqlite"),
};
const reset = () => spawnSync(process.execPath, ["server/reset.js"], { cwd, env, encoding: "utf8" });
const start = () =>
  new Promise((r) => {
    const p = spawn(process.execPath, ["server/server.js"], { cwd, env, stdio: "inherit" });
    setTimeout(() => r(p), 800);
  });
const stop = (p) => new Promise((r) => { p.on("exit", r); p.kill("SIGTERM"); });

let fails = 0;
const ok = (c, m) => { if (!c) fails++; console.log(c ? "PASS" : "FAIL", m); };
const browser = await chromium.launch({ executablePath: CHROME || undefined, headless: true });
const errors = [];
async function ctx() {
  const c = await browser.newContext({ baseURL: base });
  const p = await c.newPage();
  p.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  p.on("pageerror", (e) => errors.push(String(e)));
  return { c, p };
}
const tid = (p, id) => p.getByTestId(id);
const text = (l) => l.textContent();
async function signIn(p, acct, pw) {
  await p.goto("/login");
  await tid(p, "a-login-account").fill(acct);
  await tid(p, "a-login-password").fill(pw);
  await tid(p, "a-login-submit").click();
}

reset();
let srv = await start();
try {
  // A-01
  let { c, p } = await ctx();
  for (const r of ["/topics", "/topics/new", "/topics/welcome", "/followed", "/"]) {
    await p.goto(r);
    await p.waitForURL("**/login");
    ok(true, `signed-out ${r} -> /login`);
  }
  await signIn(p, "alice", "nope");
  await tid(p, "a-login-error").waitFor();
  ok((await text(tid(p, "a-login-error"))) === "Invalid sign-in" && (await tid(p, "a-current-account").count()) === 0, "failed sign-in");
  await signIn(p, "alice", PW_A);
  await p.waitForURL("**/topics");
  await tid(p, "a-topic-row").first().waitFor();
  ok((await text(tid(p, "a-current-account"))) === "alice", "current account");
  const row = p.locator('[data-testid="a-topic-row"][data-topic-id="welcome"]');
  ok(
    (await text(row.getByTestId("a-topic-link"))) === "Welcome board" &&
      (await row.getByTestId("a-topic-link").getAttribute("href")) === "/topics/welcome" &&
      (await text(row.getByTestId("a-topic-author"))) === "alice" &&
      (await text(row.getByTestId("a-topic-reply-count"))) === "1",
    "seed row",
  );
  ok((await text(tid(p, "a-search-summary"))) === "Search: ", "empty summary");
  await row.getByTestId("a-topic-link").click();
  await p.waitForURL("**/topics/welcome");
  await tid(p, "a-topic-detail").waitFor();
  ok(
    (await text(tid(p, "a-topic-content"))) === "Share one local project update." &&
      (await text(tid(p, "a-follow-state"))) === "not-following" &&
      (await text(tid(p, "a-follow-toggle"))) === "Follow" &&
      (await text(tid(p, "a-follower-count"))) === "0" &&
      (await tid(p, "a-reply-row").count()) === 1 &&
      (await text(tid(p, "a-reply-author"))) === "bob",
    "seed detail",
  );
  await tid(p, "a-logout").click();
  await p.waitForURL("**/login");
  await p.goto("/topics/welcome");
  await p.waitForURL("**/login");
  ok(true, "after logout detail -> login");

  // A-02
  await signIn(p, "alice", PW_A);
  await p.waitForURL("**/topics");
  await tid(p, "a-new-topic").click();
  await p.waitForURL("**/topics/new");
  ok((await tid(p, "a-topic-title").inputValue()) === "" && (await tid(p, "a-topic-body").inputValue()) === "", "empty form");
  await tid(p, "a-topic-title").fill("  Local update  ");
  await tid(p, "a-topic-body").fill("First line\nSecond line & notes");
  await tid(p, "a-topic-submit").click();
  await p.waitForURL(/\/topics\/t-/);
  const newId = p.url().split("/").pop();
  await tid(p, "a-topic-detail").waitFor();
  await p.reload();
  await tid(p, "a-topic-detail").waitFor();
  ok(
    (await text(tid(p, "a-topic-heading"))) === "Local update" &&
      (await text(tid(p, "a-topic-content"))) === "First line\nSecond line & notes" &&
      (await tid(p, "a-reply-empty").count()) === 1 &&
      (await tid(p, "a-topic-detail").getAttribute("data-topic-id")) === newId,
    "A-02 detail after reload",
  );

  // A-06 subset
  await p.goto("/topics/new");
  await tid(p, "a-topic-title").fill("x".repeat(81));
  await tid(p, "a-topic-body").fill("ok");
  await tid(p, "a-topic-submit").click();
  ok((await text(tid(p, "a-form-error"))) === "Check fields" && (await tid(p, "a-topic-title").inputValue()).length === 81, "81 title fails, retained");
  await tid(p, "a-topic-title").fill("first\r\nsecond");
  ok((await tid(p, "a-topic-title").inputValue()) === "firstsecond", "browser strips CRLF");
  await tid(p, "a-topic-title").fill("\r\n");
  ok((await tid(p, "a-topic-title").inputValue()) === "", "CRLF-only title is empty");
  await tid(p, "a-topic-submit").click();
  ok((await tid(p, "a-form-error").count()) === 1 && p.url().endsWith("/topics/new"), "empty title fails");
  await tid(p, "a-topic-title").fill("<img src=x onerror=alert(1)>");
  await tid(p, "a-topic-body").fill("  Café & planning\r\n끝  <script>alert(2)</script>");
  await tid(p, "a-topic-submit").click();
  await p.waitForURL(/\/topics\/t-/);
  await p.reload();
  await tid(p, "a-topic-detail").waitFor();
  ok(
    (await text(tid(p, "a-topic-heading"))) === "<img src=x onerror=alert(1)>" &&
      (await text(tid(p, "a-topic-content"))) === "  Café & planning\n끝  <script>alert(2)</script>" &&
      (await p.locator("img").count()) === 0,
    "markup shown as text; unicode/whitespace preserved; CRLF -> LF",
  );
  await tid(p, "a-reply-body").fill("   \n ");
  await tid(p, "a-reply-submit").click();
  ok((await tid(p, "a-form-error").count()) === 1 && (await tid(p, "a-reply-body").inputValue()) === "   \n ", "whitespace reply fails, retained");
  await tid(p, "a-reply-body").fill("Ready for review\nThanks & regards");
  await tid(p, "a-reply-submit").click();
  await tid(p, "a-reply-row").first().waitFor();
  ok(
    (await tid(p, "a-reply-body").inputValue()) === "" &&
      (await tid(p, "a-form-error").count()) === 0 &&
      (await tid(p, "a-reply-row").count()) === 1 &&
      (await text(tid(p, "a-reply-content"))) === "Ready for review\nThanks & regards",
    "reply appended, input cleared",
  );

  // A-04 follow
  await tid(p, "a-follow-toggle").click();
  await p.getByText("Unfollow").waitFor();
  ok((await text(tid(p, "a-follow-state"))) === "following" && (await text(tid(p, "a-follower-count"))) === "1", "follow");
  await tid(p, "a-nav-followed").click();
  await p.waitForURL("**/followed");
  await tid(p, "a-followed-list").getByTestId("a-topic-row").first().waitFor();
  ok((await tid(p, "a-topic-row").count()) === 1, "followed list");

  // A-05 search
  await tid(p, "a-nav-topics").click();
  await p.waitForURL("**/topics");
  await tid(p, "a-search-query").fill("  CAFÉ  ");
  await tid(p, "a-search-submit").click();
  await p.waitForURL(/q=/);
  ok(new URL(p.url()).searchParams.get("q") === "CAFÉ", "trimmed query in URL");
  await p.reload();
  await tid(p, "a-topic-row").first().waitFor();
  ok(
    (await text(tid(p, "a-search-summary"))) === "Search: CAFÉ" &&
      (await tid(p, "a-topic-row").count()) === 1 &&
      (await tid(p, "a-search-query").inputValue()) === "CAFÉ",
    "search retained after reload",
  );
  await tid(p, "a-search-query").fill("nothing-matches");
  await tid(p, "a-search-submit").click();
  await tid(p, "a-topic-empty").waitFor();
  ok((await text(tid(p, "a-topic-empty"))) === "No topics" && (await tid(p, "a-topic-row").count()) === 0, "no results");
  await tid(p, "a-search-query").fill("");
  await tid(p, "a-search-submit").click();
  await p.waitForURL(base + "/topics");
  await tid(p, "a-topic-row").first().waitFor();
  ok((await tid(p, "a-topic-row").count()) === 3 && (await tid(p, "a-topic-row").last().getAttribute("data-topic-id")) === "welcome", "all topics newest first");

  // missing routes
  await p.goto("/topics/nope");
  await tid(p, "a-not-found").waitFor();
  ok((await text(tid(p, "a-not-found"))) === "Topic not found" && (await tid(p, "a-reply-body").count()) === 0, "topic not found");
  await p.goto("/unknown-route");
  await tid(p, "a-not-found").waitFor();
  ok((await text(tid(p, "a-not-found"))) === "Page not found", "page not found");
  await c.close();

  // A-07 restart, Bob in fresh context
  await stop(srv);
  srv = await start();
  ({ c, p } = await ctx());
  await signIn(p, "bob", PW_B);
  await p.waitForURL("**/topics");
  await p.goto("/topics/" + newId);
  await tid(p, "a-topic-detail").waitFor();
  ok((await text(tid(p, "a-topic-author"))) === "alice" && (await text(tid(p, "a-follow-state"))) === "not-following", "Bob sees Alice's topic after restart");
  const res = await p.request.get("/topics");
  ok(res.headers()["x-frame-options"] === "DENY" && /frame-ancestors 'none'/.test(res.headers()["content-security-policy"]), "anti-framing headers");
  await c.close();

  // A-08 reset
  await stop(srv);
  reset();
  reset();
  srv = await start();
  ({ c, p } = await ctx());
  await signIn(p, "alice", PW_A);
  await p.waitForURL("**/topics");
  await tid(p, "a-topic-row").first().waitFor();
  ok((await tid(p, "a-topic-row").count()) === 1, "reset baseline");
  await p.goto("/topics/" + newId);
  await tid(p, "a-not-found").waitFor();
  ok(true, "removed topic shows not found");
  await p.goto("/followed");
  await tid(p, "a-followed-empty").waitFor();
  ok(true, "followed empty after reset");
  await c.close();
} catch (e) {
  fails++;
  console.log("ERROR", e);
} finally {
  await stop(srv);
  await browser.close();
}
ok(errors.length === 0, "no console/page errors " + JSON.stringify(errors));
console.log(fails ? `${fails} FAILED` : "ALL PASSED");
process.exit(fails ? 1 : 0);
