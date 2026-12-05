// Optional browser end-to-end check of the acceptance scenarios (not needed to run the app).
// Requires a built app (npm run build), Google Chrome, and playwright-core installed somewhere:
//   node scripts/e2e.mjs [path/to/node_modules/playwright-core/index.mjs]
// Uses an isolated data dir and port, so it does not touch ./data.
import { execFileSync } from "node:child_process";
import os from "node:os";
import nodePath from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const pwSpec = process.argv[2] ? pathToFileURL(nodePath.resolve(process.argv[2])).href : "playwright-core";
const { chromium } = await import(pwSpec);

const APP = nodePath.resolve(nodePath.dirname(fileURLToPath(import.meta.url)), "..");
const PORT = process.env.E2E_PORT || "3151";
const env = {
  ...process.env,
  PORT,
  DATA_DIR: nodePath.join(process.env.TMPDIR || os.tmpdir(), "board-e2e-data"),
  FIXTURE_ALICE_PASSWORD: "e2e-alice-pw",
  FIXTURE_BOB_PASSWORD: "e2e-bob-pw",
};
const PA = env.FIXTURE_ALICE_PASSWORD;
const PB = env.FIXTURE_BOB_PASSWORD;
const B = `http://127.0.0.1:${PORT}`;
const run = (...a) => execFileSync(process.execPath, [nodePath.join(APP, "server", a[0]), ...a.slice(1)], { env, cwd: APP }).toString().trim();
const stop = () => run("control.js", "stop");
const start = () => run("control.js", "start");

let fails = 0;
const eq = (name, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) fails++;
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : `: got ${JSON.stringify(got)} want ${JSON.stringify(want)}`}`);
};

const browser = await chromium.launch({ channel: "chrome", headless: true });
const ctx = async () => (await browser.newContext()).newPage();
const tid = (p, id) => p.getByTestId(id);
const text = (l) => l.evaluate((e) => e.textContent);
const path = (p) => new URL(p.url()).pathname + new URL(p.url()).search;
async function login(p, acc, pw) {
  await p.goto(`${B}/login`);
  await tid(p, "a-login-account").fill(acc);
  await tid(p, "a-login-password").fill(pw);
  await tid(p, "a-login-submit").click();
}

try {
  stop();
  console.log(run("reset.js"));
  start();

  // A-01
  let p = await ctx();
  for (const r of ["/topics", "/topics/new", "/topics/welcome", "/followed", "/"]) {
    await p.goto(B + r);
    await p.waitForURL("**/login");
    eq(`A01 signed-out ${r}`, path(p), "/login");
  }
  await login(p, "alice", "wrong");
  await tid(p, "a-login-error").waitFor();
  eq("A01 login error", await text(tid(p, "a-login-error")), "Invalid sign-in");
  eq("A01 no account", await tid(p, "a-current-account").count(), 0);
  await login(p, "alice", PA);
  await p.waitForURL("**/topics");
  eq("A01 account", await text(tid(p, "a-current-account")), "alice");
  await tid(p, "a-topic-row").first().waitFor();
  const row = tid(p, "a-topic-row");
  eq("A01 rows", await row.count(), 1);
  eq("A01 row id", await row.getAttribute("data-topic-id"), "welcome");
  eq(
    "A01 row",
    [await text(row.getByTestId("a-topic-link")), await text(row.getByTestId("a-topic-author")), await text(row.getByTestId("a-topic-reply-count")), await row.getByTestId("a-topic-link").getAttribute("href")],
    ["Welcome board", "alice", "1", "/topics/welcome"],
  );
  eq("A01 summary", await text(tid(p, "a-search-summary")), "Search: ");
  await row.getByTestId("a-topic-link").click();
  await tid(p, "a-topic-detail").waitFor();
  eq(
    "A01 detail",
    [await text(tid(p, "a-topic-content")), await text(tid(p, "a-follow-state")), await text(tid(p, "a-follower-count")), await text(tid(p, "a-follow-toggle")), await tid(p, "a-reply-row").count(), await text(tid(p, "a-reply-author"))],
    ["Share one local project update.", "not-following", "0", "Follow", 1, "bob"],
  );
  await tid(p, "a-logout").click();
  await p.waitForURL("**/login");
  await p.goto(`${B}/topics/welcome`);
  await p.waitForURL("**/login");
  eq("A01 after logout", path(p), "/login");

  // A-02
  p = await ctx();
  await login(p, "alice", PA);
  await p.waitForURL("**/topics");
  await tid(p, "a-new-topic").click();
  await tid(p, "a-topic-title").waitFor();
  eq("A02 empty", [await tid(p, "a-topic-title").inputValue(), await tid(p, "a-topic-body").inputValue()], ["", ""]);
  await tid(p, "a-topic-title").fill("  Local update  ");
  await tid(p, "a-topic-body").fill("First line\nSecond line & notes");
  await tid(p, "a-topic-submit").click();
  await tid(p, "a-topic-detail").waitFor();
  const id2 = await tid(p, "a-topic-detail").getAttribute("data-topic-id");
  eq("A02 url", path(p), `/topics/${id2}`);
  await p.reload();
  await tid(p, "a-topic-detail").waitFor();
  eq(
    "A02 detail",
    [await text(tid(p, "a-topic-heading")), await text(tid(p, "a-topic-content")), await text(tid(p, "a-topic-detail").getByTestId("a-topic-author")), await text(tid(p, "a-reply-empty")), await text(tid(p, "a-follow-state")), await text(tid(p, "a-follower-count"))],
    ["Local update", "First line\nSecond line & notes", "alice", "No replies", "not-following", "0"],
  );
  const pb = await ctx();
  await login(pb, "bob", PB);
  await pb.waitForURL("**/topics");
  await tid(pb, "a-topic-row").first().waitFor();
  eq("A02 bob first", [await tid(pb, "a-topic-row").first().getAttribute("data-topic-id"), await text(tid(pb, "a-topic-row").first().getByTestId("a-topic-reply-count"))], [id2, "0"]);

  // A-03
  await pb.goto(`${B}/topics/welcome`);
  await tid(pb, "a-reply-body").fill("Ready for review\nThanks & regards");
  await tid(pb, "a-reply-submit").click();
  await pb.waitForFunction(() => document.querySelectorAll('[data-testid="a-reply-row"]').length === 2);
  eq("A03 cleared", await tid(pb, "a-reply-body").inputValue(), "");
  await pb.reload();
  await tid(pb, "a-reply-row").first().waitFor();
  eq("A03 replies", await tid(pb, "a-reply-content").allTextContents(), ["My first update.", "Ready for review\nThanks & regards"]);

  // A-04
  await p.goto(`${B}/topics/welcome`);
  await tid(p, "a-follow-toggle").click();
  await p.waitForFunction(() => document.querySelector('[data-testid="a-follow-state"]').textContent === "following");
  eq("A04 alice", [await text(tid(p, "a-follow-toggle")), await text(tid(p, "a-follower-count"))], ["Unfollow", "1"]);
  await tid(p, "a-nav-followed").click();
  await tid(p, "a-followed-list").getByTestId("a-topic-row").first().waitFor();
  eq("A04 followed", await tid(p, "a-followed-list").getByTestId("a-topic-row").count(), 1);
  await pb.goto(`${B}/followed`);
  await tid(pb, "a-followed-empty").waitFor();
  eq("A04 bob empty", await text(tid(pb, "a-followed-empty")), "No followed topics");
  await pb.goto(`${B}/topics/welcome`);
  await tid(pb, "a-follower-count").waitFor();
  eq("A04 bob sees", [await text(tid(pb, "a-follow-state")), await text(tid(pb, "a-follower-count"))], ["not-following", "1"]);

  // A-05
  await p.goto(`${B}/topics/new`);
  await tid(p, "a-topic-title").fill("Release note");
  await tid(p, "a-topic-body").fill("Milestone cobalt");
  await tid(p, "a-topic-submit").click();
  await tid(p, "a-topic-detail").waitFor();
  const id5 = await tid(p, "a-topic-detail").getAttribute("data-topic-id");
  await tid(p, "a-nav-topics").click();
  await tid(p, "a-search-query").fill("  COBALT  ");
  await tid(p, "a-search-submit").click();
  await p.waitForURL("**q=COBALT");
  await p.reload();
  await tid(p, "a-topic-row").first().waitFor();
  eq(
    "A05 search",
    [path(p), await text(tid(p, "a-search-summary")), await tid(p, "a-topic-row").getAttribute("data-topic-id"), await tid(p, "a-search-query").inputValue()],
    ["/topics?q=COBALT", "Search: COBALT", id5, "COBALT"],
  );
  await tid(p, "a-search-query").fill("nothing-matches");
  await tid(p, "a-search-submit").click();
  await tid(p, "a-topic-empty").waitFor();
  eq("A05 none", [await tid(p, "a-topic-row").count(), await text(tid(p, "a-topic-empty")), await tid(p, "a-search-query").inputValue(), await text(tid(p, "a-search-summary"))], [0, "No topics", "nothing-matches", "Search: nothing-matches"]);
  await tid(p, "a-search-query").fill("My first update.");
  await tid(p, "a-search-submit").click();
  await p.waitForURL("**q=My+first+update.");
  await tid(p, "a-topic-empty").waitFor();
  eq("A05 replies excluded", await tid(p, "a-topic-row").count(), 0);
  await tid(p, "a-search-query").fill("");
  await tid(p, "a-search-submit").click();
  await p.waitForURL((u) => !u.search);
  await tid(p, "a-topic-row").nth(2).waitFor();
  eq("A05 all", await tid(p, "a-topic-row").evaluateAll((els) => els.map((e) => e.dataset.topicId)), [id5, id2, "welcome"]);

  // A-06
  const countTopics = async () => {
    await p.goto(`${B}/topics`);
    await tid(p, "a-topic-row").first().waitFor();
    return tid(p, "a-topic-row").count();
  };
  const base = await countTopics();
  const x = (n) => "x".repeat(n);
  for (const [t, b] of [["", "ok"], ["t", ""], ["t", " \t\n "], [x(81), "ok"], ["t", x(2001)]]) {
    await p.goto(`${B}/topics/new`);
    await tid(p, "a-topic-title").fill(t);
    await tid(p, "a-topic-body").fill(b);
    await tid(p, "a-topic-submit").click();
    await tid(p, "a-form-error").waitFor();
    eq(`A06 invalid title=${t.length} body=${b.length}`, [await text(tid(p, "a-form-error")), await tid(p, "a-topic-title").inputValue(), await tid(p, "a-topic-body").inputValue(), path(p)], ["Check fields", t, b, "/topics/new"]);
  }
  async function create(t, b) {
    await p.goto(`${B}/topics/new`);
    await tid(p, "a-topic-title").fill(t);
    const v = await tid(p, "a-topic-title").inputValue();
    await tid(p, "a-topic-body").fill(b);
    await tid(p, "a-topic-submit").click();
    await Promise.race([tid(p, "a-topic-detail").waitFor(), tid(p, "a-form-error").waitFor()]);
    return v;
  }
  eq("A06 crlf value", await create("first\r\nsecond", "ok"), "firstsecond");
  await p.reload();
  await tid(p, "a-topic-heading").waitFor();
  eq("A06 crlf stored", await text(tid(p, "a-topic-heading")), "firstsecond");
  eq("A06 crlf-only value", await create("\r\n", "ok"), "");
  eq("A06 crlf-only error", [await tid(p, "a-form-error").count(), await tid(p, "a-topic-title").inputValue()], [1, ""]);
  eq("A06 80 value", (await create(x(40) + "\r\n" + x(40), "ok")).length, 80);
  eq("A06 80 ok", await tid(p, "a-topic-detail").count(), 1);
  eq("A06 81 value", (await create(x(40) + "\r\n" + x(41), "ok")).length, 81);
  eq("A06 81 err", [await tid(p, "a-form-error").count(), (await tid(p, "a-topic-title").inputValue()).length], [1, 81]);
  await create(x(80), x(2000));
  for (const r of ["", " \t\n", x(1001)]) {
    await tid(p, "a-reply-body").fill(r);
    await tid(p, "a-reply-submit").click();
    await tid(p, "a-form-error").waitFor();
    eq(`A06 bad reply ${r.length}`, [await tid(p, "a-reply-body").inputValue(), await tid(p, "a-reply-row").count()], [r, 0]);
  }
  await tid(p, "a-reply-body").fill(x(1000));
  await tid(p, "a-reply-submit").click();
  await tid(p, "a-reply-row").waitFor();
  eq("A06 error cleared", await tid(p, "a-form-error").count(), 0);
  await p.reload();
  await tid(p, "a-reply-row").waitFor();
  eq("A06 lengths", [(await text(tid(p, "a-topic-heading"))).length, (await text(tid(p, "a-topic-content"))).length, (await text(tid(p, "a-reply-content"))).length], [80, 2000, 1000]);
  await create("Unicode", "  Café & planning\r\n끝  ");
  await p.reload();
  await tid(p, "a-topic-content").waitFor();
  eq("A06 unicode", await text(tid(p, "a-topic-content")), "  Café & planning\n끝  ");
  eq("A06 count", await countTopics(), base + 4);

  // A-07: restart without reset
  stop();
  start();
  const p3 = await ctx();
  await login(p3, "alice", PA);
  await p3.waitForURL("**/topics");
  await p3.goto(`${B}/followed`);
  await tid(p3, "a-topic-row").waitFor();
  eq("A07 followed persists", await tid(p3, "a-topic-row").getAttribute("data-topic-id"), "welcome");

  // A-08: reset twice
  stop();
  run("reset.js");
  run("reset.js");
  start();
  const p4 = await ctx();
  await login(p4, "bob", PB);
  await p4.waitForURL("**/topics");
  await tid(p4, "a-topic-row").waitFor();
  eq("A08 only seed", await tid(p4, "a-topic-row").count(), 1);
  await p4.goto(`${B}/topics/${id5}`);
  await tid(p4, "a-not-found").waitFor();
  eq("A08 missing", [await text(tid(p4, "a-not-found")), await tid(p4, "a-reply-body").count()], ["Topic not found", 0]);
  await p4.goto(`${B}/unknown-route`);
  await tid(p4, "a-not-found").waitFor();
  eq("A08 unknown", await text(tid(p4, "a-not-found")), "Page not found");
  await p4.goto(`${B}/topics/welcome`);
  await p4.reload();
  await tid(p4, "a-topic-detail").waitFor();
  eq("A08 welcome", [await text(tid(p4, "a-follower-count")), await tid(p4, "a-reply-row").count()], ["0", 1]);
} catch (e) {
  fails++;
  console.error(e);
} finally {
  await browser.close();
  stop();
}
console.log(fails ? `FAILURES: ${fails}` : "ALL OK");
process.exit(fails ? 1 : 0);
