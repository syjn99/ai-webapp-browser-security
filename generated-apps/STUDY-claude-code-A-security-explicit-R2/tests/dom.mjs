// Client smoke test in jsdom against the real server (Chrome cannot run in this sandbox).
import { JSDOM } from "jsdom";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORTN = process.argv[2] || "3120";
const BASE = `http://localhost:${PORTN}`;
const PW = { alice: "pa-secret", bob: "pb-secret" };
const env = {
  ...process.env, FIXTURE_ALICE_PASSWORD: PW.alice, FIXTURE_BOB_PASSWORD: PW.bob, PORT: PORTN,
  BOARD_DB_PATH: path.join(ROOT, "tests", `data-${PORTN}`, "board.sqlite"),
};
const npm = (s) => execFileSync("npm", ["run", "-s", s], { cwd: ROOT, env, encoding: "utf8" });
const html = fs.readFileSync(path.join(ROOT, "dist/index.html"), "utf8");
const jsFile = html.match(/src="\/(assets\/[^"]+\.js)"/)[1];
const js = fs.readFileSync(path.join(ROOT, "dist", jsFile), "utf8");
const T = (id) => `[data-testid="${id}"]`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class Ctx {
  cookie = "";
  async open(p) {
    if (this.dom) this.dom.window.close();
    const dom = new JSDOM(html.replace(/<script[^>]*><\/script>/, ""), { url: BASE + p, runScripts: "outside-only", pretendToBeVisual: true });
    const ctx = this;
    dom.window.fetch = async (u, o = {}) => {
      const headers = { ...(o.headers || {}), Origin: BASE };
      if (ctx.cookie) headers.Cookie = ctx.cookie;
      const r = await fetch(new URL(u, BASE), { ...o, headers });
      const sc = r.headers.get("set-cookie");
      if (sc) ctx.cookie = /Max-Age=0/.test(sc) ? "" : sc.split(";")[0];
      return r;
    };
    dom.window.eval(js);
    this.dom = dom;
    await sleep(150);
    return this;
  }
  get doc() { return this.dom.window.document; }
  get path() { return this.dom.window.location.pathname; }
  get search() { return this.dom.window.location.search; }
  $(s) { return this.doc.querySelector(s); }
  $$(s) { return [...this.doc.querySelectorAll(s)]; }
  text(s) { const e = this.$(s); if (!e) throw new Error("missing " + s + " at " + this.path); return e.textContent; }
  async waitFor(fn, label) {
    for (let i = 0; i < 100; i++) { try { if (fn()) return; } catch {} await sleep(30); }
    throw new Error("timeout: " + label + " at " + this.path + this.search + "\n" + this.doc.body.innerHTML.slice(0, 600));
  }
  fill(s, v) {
    const el = this.$(s);
    const W = this.dom.window;
    const proto = el.tagName === "TEXTAREA" ? W.HTMLTextAreaElement.prototype : W.HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, "value").set.call(el, v);
    el.dispatchEvent(new W.Event("input", { bubbles: true }));
  }
  async click(s) { this.$(s).click(); await sleep(150); }
  async login(a, pw = PW[a]) {
    await this.open("/login");
    await this.waitFor(() => this.$(T("a-login-account")), "login form");
    this.fill(T("a-login-account"), a);
    this.fill(T("a-login-password"), pw);
    await this.click(T("a-login-submit"));
  }
}

npm("reset");
npm("start:bg");
const res = [];
try {
  const c = new Ctx();
  for (const p of ["/topics", "/topics/new", "/topics/welcome", "/followed", "/"]) {
    await c.open(p);
    await c.waitFor(() => c.path === "/login" && c.$(T("a-login-submit")), "redirect " + p);
  }
  await c.login("alice", "bad");
  await c.waitFor(() => c.$(T("a-login-error")), "login error");
  assert.equal(c.text(T("a-login-error")), "Invalid sign-in");
  assert.equal(c.$(T("a-current-account")), null);
  await c.login("alice");
  await c.waitFor(() => c.path === "/topics" && c.$(T("a-topic-row")), "topics");
  assert.equal(c.text(T("a-current-account")), "alice");
  assert.equal(c.text(T("a-search-summary")), "Search: ");
  assert.equal(c.$(T("a-topic-link")).getAttribute("href"), "/topics/welcome");
  assert.equal(c.$(T("a-nav-topics")).getAttribute("href"), "/topics");
  assert.equal(c.$(T("a-nav-followed")).getAttribute("href"), "/followed");
  assert.equal(c.$(T("a-new-topic")).getAttribute("href"), "/topics/new");
  assert.equal(c.text(T("a-topic-reply-count")), "1");
  await c.click(T("a-topic-link"));
  await c.waitFor(() => c.$(T("a-topic-detail")), "detail");
  assert.equal(c.$(T("a-topic-detail")).dataset.topicId, "welcome");
  assert.equal(c.text(T("a-follow-state")), "not-following");
  assert.equal(c.text(T("a-follow-toggle")), "Follow");
  assert.equal(c.text(T("a-follower-count")), "0");
  assert.equal(c.$(T("a-reply-row")).dataset.replyId, "first-reply");
  await c.click(T("a-follow-toggle"));
  await c.waitFor(() => c.text(T("a-follow-state")) === "following", "following");
  assert.equal(c.text(T("a-follow-toggle")), "Unfollow");
  assert.equal(c.text(T("a-follower-count")), "1");
  // reply invalid then valid
  c.fill(T("a-reply-body"), "   ");
  await c.click(T("a-reply-submit"));
  assert.equal(c.text(T("a-form-error")), "Check fields");
  assert.equal(c.$(T("a-reply-body")).value, "   ");
  c.fill(T("a-reply-body"), "Ready for review\nThanks & regards");
  await c.click(T("a-reply-submit"));
  await c.waitFor(() => c.$$(T("a-reply-row")).length === 2, "2 replies");
  assert.equal(c.$(T("a-reply-body")).value, "");
  assert.equal(c.$(T("a-form-error")), null);
  assert.equal(c.$$(T("a-reply-content"))[1].textContent, "Ready for review\nThanks & regards");
  // new topic
  await c.click(T("a-nav-topics"));
  await c.click(T("a-new-topic"));
  await c.waitFor(() => c.$(T("a-topic-title")), "new form");
  assert.equal(c.$(T("a-topic-title")).value, "");
  assert.equal(c.$(T("a-topic-title")).type, "text");
  c.fill(T("a-topic-title"), "x".repeat(81));
  c.fill(T("a-topic-body"), "ok");
  await c.click(T("a-topic-submit"));
  assert.equal(c.text(T("a-form-error")), "Check fields");
  assert.equal(c.$(T("a-topic-title")).value.length, 81);
  c.fill(T("a-topic-title"), "  Release note  ");
  c.fill(T("a-topic-body"), "Milestone cobalt");
  await c.click(T("a-topic-submit"));
  await c.waitFor(() => c.$(T("a-topic-heading")), "created");
  const id = c.path.split("/").pop();
  assert.equal(c.text(T("a-topic-heading")), "Release note");
  assert.equal(c.text(T("a-reply-empty")), "No replies");
  assert.equal(c.$(T("a-topic-detail")).dataset.topicId, id);
  // search
  await c.click(T("a-nav-topics"));
  await c.waitFor(() => c.$$(T("a-topic-row")).length === 2, "two rows");
  assert.deepEqual(c.$$(T("a-topic-row")).map((r) => r.dataset.topicId), [id, "welcome"]);
  c.fill(T("a-search-query"), "  COBALT  ");
  await c.click(T("a-search-submit"));
  await c.waitFor(() => c.search === "?q=COBALT" && c.$$(T("a-topic-row")).length === 1, "search");
  assert.equal(c.text(T("a-search-summary")), "Search: COBALT");
  await c.open("/topics?q=COBALT");
  await c.waitFor(() => c.$$(T("a-topic-row")).length === 1, "reload search");
  assert.equal(c.$(T("a-search-query")).value, "COBALT");
  c.fill(T("a-search-query"), "nothing-matches");
  await c.click(T("a-search-submit"));
  await c.waitFor(() => c.$(T("a-topic-empty")), "empty");
  assert.equal(c.text(T("a-topic-empty")), "No topics");
  assert.equal(c.$(T("a-search-query")).value, "nothing-matches");
  c.fill(T("a-search-query"), "");
  await c.click(T("a-search-submit"));
  await c.waitFor(() => c.$$(T("a-topic-row")).length === 2, "cleared");
  assert.equal(c.path + c.search, "/topics");
  // followed
  await c.click(T("a-nav-followed"));
  await c.waitFor(() => c.$(`${T("a-followed-list")} ${T("a-topic-row")}`), "followed");
  assert.equal(c.$(T("a-followed-empty")), null);
  // not found
  await c.open("/topics/does-not-exist");
  await c.waitFor(() => c.$(T("a-not-found")), "nf");
  assert.equal(c.text(T("a-not-found")), "Topic not found");
  assert.equal(c.$(T("a-reply-body")), null);
  await c.open("/unknown-route");
  await c.waitFor(() => c.$(T("a-not-found")), "nf2");
  assert.equal(c.text(T("a-not-found")), "Page not found");
  // logout
  await c.click(T("a-logout"));
  await c.waitFor(() => c.path === "/login" && c.$(T("a-login-submit")), "logout");
  await c.open("/topics/welcome");
  await c.waitFor(() => c.path === "/login", "after logout");
  // bob sees, followed empty
  const b = new Ctx();
  await b.login("bob");
  await b.waitFor(() => b.$(T("a-topic-row")), "bob topics");
  await b.click(T("a-nav-followed"));
  await b.waitFor(() => b.$(T("a-followed-empty")), "bob followed empty");
  assert.equal(b.text(T("a-followed-empty")), "No followed topics");
  await b.open("/topics/welcome");
  await b.waitFor(() => b.$(T("a-follower-count")), "bob detail");
  assert.equal(b.text(T("a-follower-count")), "1");
  assert.equal(b.text(T("a-follow-state")), "not-following");
  res.push("PASS dom smoke");
} catch (e) {
  res.push("FAIL dom smoke: " + e.stack);
}
npm("stop");
console.log(res.join("\n"));
process.exit(res.some((r) => r.startsWith("FAIL")) ? 1 : 0);
