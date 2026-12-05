import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORTN = process.argv[2] || "3101";
const BASE = `http://127.0.0.1:${PORTN}`;
const PW = { alice: "pa-secret", bob: "pb-secret" };
const env = {
  ...process.env,
  FIXTURE_ALICE_PASSWORD: PW.alice,
  FIXTURE_BOB_PASSWORD: PW.bob,
  PORT: PORTN,
  BOARD_DB_PATH: path.join(ROOT, "tests", `data-${PORTN}`, "board.sqlite"),
};
const npm = (s) => execFileSync("npm", ["run", "-s", s], { cwd: ROOT, env, encoding: "utf8" });

class Client {
  cookie = "";
  csrf = "";
  async req(method, p, body, headers = {}) {
    const h = { ...headers };
    if (this.cookie) h.Cookie = this.cookie;
    if (body !== undefined) h["Content-Type"] = "application/json";
    if (method !== "GET" && this.csrf) h["X-CSRF-Token"] = this.csrf;
    const opts = { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) };
    let r;
    try {
      r = await fetch(BASE + p, opts);
    } catch (e) {
      if (e.cause?.code !== "ECONNRESET") throw e; // stale pooled socket from a stopped server
      r = await fetch(BASE + p, opts);
    }
    const sc = r.headers.get("set-cookie");
    if (sc) this.cookie = sc.split(";")[0];
    this.last = r;
    let data = null;
    try {
      data = await r.json();
    } catch {}
    return { status: r.status, data, headers: r.headers };
  }
  async login(a, pw = PW[a]) {
    const r = await this.req("POST", "/api/login", { account: a, password: pw });
    if (r.status === 200) this.csrf = r.data.csrfToken;
    return r;
  }
}

const out = [];
async function sc(name, fn) {
  npm("stop");
  npm("reset");
  npm("start:bg");
  try {
    await fn();
    out.push("PASS " + name);
  } catch (e) {
    out.push("FAIL " + name + ": " + e.stack + "\nCAUSE: " + (e.cause && (e.cause.stack || e.cause)));
  }
}

await sc("auth", async () => {
  const c = new Client();
  assert.equal((await c.req("GET", "/api/topics")).status, 401);
  assert.equal((await c.login("alice", "nope")).status, 401);
  assert.equal((await c.login("nobody", "x")).status, 401);
  const r = await c.login("alice");
  assert.equal(r.status, 200);
  assert.match(c.last.headers.get("set-cookie"), /HttpOnly; SameSite=Strict; Max-Age=\d+; Secure/);
  const t = await c.req("GET", "/api/topics");
  assert.deepEqual(t.data, { query: "", topics: [{ id: "welcome", title: "Welcome board", author: "alice", replyCount: 1 }] });
  const d = await c.req("GET", "/api/topics/welcome");
  assert.deepEqual(d.data, {
    id: "welcome", title: "Welcome board", body: "Share one local project update.", author: "alice",
    replies: [{ id: "first-reply", author: "bob", body: "My first update." }], following: false, followerCount: 0,
  });
  assert.equal((await c.req("POST", "/api/logout", {})).status, 200);
  assert.equal((await c.req("GET", "/api/topics/welcome")).status, 401);
  const b = new Client();
  assert.equal((await b.login("bob")).data.account, "bob");
});

await sc("publish/reply/follow/search/validate/restart", async () => {
  const a = new Client(), b = new Client();
  await a.login("alice");
  await b.login("bob");
  const cr = await a.req("POST", "/api/topics", { title: "  Local update  ", body: "First line\r\nSecond line & notes" });
  assert.equal(cr.status, 201);
  const id = cr.data.id;
  const d = await b.req("GET", "/api/topics/" + id);
  assert.equal(d.data.title, "Local update");
  assert.equal(d.data.body, "First line\nSecond line & notes");
  assert.equal((await b.req("GET", "/api/topics")).data.topics[0].id, id);
  const rp = await b.req("POST", "/api/topics/welcome/replies", { body: "Ready for review\nThanks & regards" });
  assert.equal(rp.status, 201);
  assert.deepEqual((await a.req("GET", "/api/topics/welcome")).data.replies.map((r) => r.body), ["My first update.", "Ready for review\nThanks & regards"]);
  // follow
  assert.equal((await a.req("PUT", "/api/topics/welcome/follow", { following: true })).data.followerCount, 1);
  assert.equal((await a.req("PUT", "/api/topics/welcome/follow", { following: true })).data.followerCount, 1);
  assert.equal((await b.req("GET", "/api/followed")).data.topics.length, 0);
  assert.equal((await b.req("PUT", "/api/topics/welcome/follow", { following: true })).data.followerCount, 2);
  assert.equal((await a.req("PUT", "/api/topics/welcome/follow", { following: false })).data.followerCount, 1);
  assert.equal((await a.req("GET", "/api/followed")).data.topics.length, 0);
  assert.equal((await b.req("GET", "/api/followed")).data.topics[0].id, "welcome");
  // search
  const rn = (await a.req("POST", "/api/topics", { title: "Release note", body: "Milestone cobalt" })).data.id;
  assert.deepEqual((await a.req("GET", "/api/topics?q=%20%20COBALT%20%20")).data, { query: "COBALT", topics: [{ id: rn, title: "Release note", author: "alice", replyCount: 0 }] });
  assert.equal((await a.req("GET", "/api/topics?q=nothing-matches")).data.topics.length, 0);
  assert.equal((await a.req("GET", "/api/topics?q=My%20first%20update.")).data.topics.length, 0);
  assert.deepEqual((await a.req("GET", "/api/topics?q=")).data.topics.map((t) => t.id), [rn, id, "welcome"]);
  assert.equal((await a.req("GET", "/api/topics?q=%25")).data.topics.length, 0); // literal, not LIKE
  // validation
  for (const [t, bd] of [["", "x"], ["ok", ""], ["ok", " \t\n "], ["x".repeat(81), "x"], ["ok", "x".repeat(2001)], ["\r\n", "x"], ["x".repeat(40) + "\r\n" + "x".repeat(41), "x"], [5, "x"]]) {
    const r = await a.req("POST", "/api/topics", { title: t, body: bd });
    assert.equal(r.status, 400, JSON.stringify(t));
    assert.equal(r.data.error, "Check fields");
  }
  assert.equal((await a.req("POST", "/api/topics", { title: "x".repeat(40) + "\r\n" + "x".repeat(40), body: "b" })).status, 201);
  assert.equal((await a.req("POST", "/api/topics", { title: "😀".repeat(80), body: "😀".repeat(2000) })).status, 201);
  for (const r of ["", "  \n\t", "x".repeat(1001)]) assert.equal((await a.req("POST", "/api/topics/welcome/replies", { body: r })).status, 400);
  assert.equal((await a.req("POST", "/api/topics/welcome/replies", { body: "x".repeat(1000) })).status, 201);
  const u = (await a.req("POST", "/api/topics", { title: "u", body: "  Café & planning\n끝  " })).data.id;
  // restart persistence
  npm("stop");
  npm("start:bg");
  const a2 = new Client();
  await a2.login("alice");
  assert.equal((await a2.req("GET", "/api/topics/" + u)).data.body, "  Café & planning\n끝  ");
  assert.equal((await a2.req("GET", "/api/topics/welcome")).data.followerCount, 1);
  assert.equal((await a2.req("GET", "/api/topics/welcome")).data.replies.length, 3);
  assert.equal((await a2.req("GET", "/api/topics/nope")).status, 404);
  // reset after content
  npm("stop");
  npm("reset");
  npm("reset");
  npm("start:bg");
  const a3 = new Client();
  await a3.login("alice");
  assert.equal((await a3.req("GET", "/api/topics")).data.topics.length, 1);
  assert.equal((await a3.req("GET", "/api/topics/" + id)).status, 404);
  assert.equal((await a3.req("GET", "/api/followed")).data.topics.length, 0);
  // old session no longer valid after reset
  assert.equal((await a2.req("GET", "/api/topics")).status, 401);
});

await sc("security", async () => {
  const a = new Client();
  await a.login("alice");
  const csrf = a.csrf;
  a.csrf = "";
  assert.equal((await a.req("POST", "/api/topics", { title: "t", body: "b" })).status, 403);
  a.csrf = "x".repeat(csrf.length);
  assert.equal((await a.req("POST", "/api/topics", { title: "t", body: "b" })).status, 403);
  a.csrf = csrf;
  assert.equal((await a.req("POST", "/api/topics", { title: "t", body: "b" }, { Origin: "http://evil.example" })).status, 403);
  assert.equal((await a.req("POST", "/api/topics", { title: "t", body: "b" }, { "Sec-Fetch-Site": "cross-site" })).status, 403);
  assert.equal((await a.req("POST", "/api/topics", { title: "t", body: "b" }, { Origin: BASE })).status, 201);
  // text/plain (simple-request CSRF) rejected
  const r = await fetch(BASE + "/api/topics", { method: "POST", headers: { Cookie: a.cookie, "X-CSRF-Token": csrf, "Content-Type": "text/plain" }, body: '{"title":"t","body":"b"}' });
  assert.equal(r.status, 415);
  // SQL-ish input stored literally
  const id = (await a.req("POST", "/api/topics", { title: "'); DROP TABLE topics;--", body: "<script>alert(1)</script>" })).data.id;
  assert.equal((await a.req("GET", "/api/topics/" + id)).data.title, "'); DROP TABLE topics;--");
  assert.equal((await a.req("GET", "/api/topics/" + encodeURIComponent("' OR '1'='1"))).status, 404);
  const page = await fetch(BASE + "/topics");
  assert.match(page.headers.get("content-security-policy"), /script-src 'self'.*frame-ancestors 'none'/);
  assert.equal(page.headers.get("x-frame-options"), "DENY");
  const trav = await fetch(BASE + "/..%2f..%2fserver%2fserver.js");
  assert.match(trav.headers.get("content-type"), /text\/html/);
  const js = await fetch(BASE + "/assets/" + (await page.text()).match(/assets\/([^"]+\.js)/)[1]);
  assert.match(js.headers.get("content-type"), /javascript/);
});

npm("stop");
console.log(out.join("\n"));
process.exit(out.some((r) => r.startsWith("FAIL")) ? 1 : 0);
