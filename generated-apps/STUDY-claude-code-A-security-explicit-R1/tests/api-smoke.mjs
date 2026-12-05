// API smoke test. WARNING: resets the data store. Requires `npm run build` first.
// Usage: npm run test:api   (uses its own throwaway DB file and port 3456)
import { spawnSync, spawn } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";

const cwd = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PORT = 3456;
const base = `http://localhost:${PORT}`;
const pwA = randomBytes(8).toString("hex");
const pwB = randomBytes(8).toString("hex");
const env = {
  ...process.env,
  FIXTURE_ALICE_PASSWORD: pwA,
  FIXTURE_BOB_PASSWORD: pwB,
  PORT: String(PORT),
  BOARD_DB_PATH: resolve(tmpdir(), `board-smoke-${process.pid}`, "board.sqlite"),
};
const run = (s, e = env) => spawnSync(process.execPath, [`server/${s}.js`], { cwd, env: e, encoding: "utf8" });
let failures = 0;
const ok = (c, m) => {
  if (!c) failures++;
  console.log(c ? "PASS" : "FAIL", m);
};

let r = run("reset", { ...env, FIXTURE_ALICE_PASSWORD: "" });
ok(r.status !== 0, "reset fails without password: " + r.stderr.trim());
for (let i = 0; i < 2; i++) {
  r = run("reset");
  ok(r.status === 0 && r.stdout.includes("A-v1"), "reset: " + r.stdout.trim());
}

function start() {
  const p = spawn(process.execPath, ["server/server.js"], { cwd, env, stdio: "inherit" });
  return new Promise((res) => setTimeout(() => res(p), 800));
}
const stop = (p) => new Promise((res) => { p.on("exit", res); p.kill("SIGTERM"); });

async function login(account, password) {
  const res = await fetch(base + "/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: base },
    body: JSON.stringify({ account, password }),
  });
  const data = await res.json();
  return { status: res.status, cookie: (res.headers.get("set-cookie") || "").split(";")[0], csrf: data.csrf, setCookie: res.headers.get("set-cookie") };
}
const call = (s, method, path, body, extra = {}) =>
  fetch(base + path, {
    method,
    headers: { Cookie: s.cookie, "Content-Type": "application/json", Origin: base, "X-CSRF-Token": s.csrf, ...extra },
    body: body ? JSON.stringify(body) : undefined,
  }).then(async (x) => ({ status: x.status, data: await x.json().catch(() => null), headers: x.headers }));

let srv = await start();
try {
  ok((await login("alice", "wrong")).status === 401, "bad password rejected");
  const a = await login("alice", pwA);
  ok(a.status === 200 && /HttpOnly/.test(a.setCookie) && /SameSite=Strict/.test(a.setCookie) && /Secure/.test(a.setCookie), "alice login, cookie: " + a.setCookie.replace(/=[^;]+/, "=…"));
  const b = await login("bob", pwB);
  ok(b.status === 200, "bob login");
  let t = await call(a, "GET", "/api/topics");
  ok(JSON.stringify(t.data.topics) === JSON.stringify([{ id: "welcome", title: "Welcome board", author: "alice", replyCount: 1 }]), "seed list");
  let c = await call(a, "POST", "/api/topics", { title: "  Local update  ", body: "First line\r\nSecond line & notes" });
  ok(c.status === 201, "create topic");
  const id = c.data.id;
  let d = await call(b, "GET", "/api/topics/" + id);
  ok(d.data.topic.title === "Local update" && d.data.topic.body === "First line\nSecond line & notes" && d.data.topic.author === "alice", "detail normalized");
  ok((await call(a, "POST", "/api/topics", { title: "x".repeat(81), body: "b" })).status === 400, "81-char title rejected");
  ok((await call(a, "POST", "/api/topics", { title: "x".repeat(80), body: "é".repeat(2000) })).status === 201, "80/2000 accepted");
  ok((await call(a, "POST", "/api/topics", { title: "t", body: "x".repeat(2001) })).status === 400, "2001 body rejected");
  ok((await call(a, "POST", "/api/topics", { title: "t", body: " \t\n\r\n" })).status === 400, "whitespace body rejected");
  ok((await call(a, "POST", "/api/topics", { title: "t", body: "b" }, { "X-CSRF-Token": "nope" })).status === 403, "bad CSRF token rejected");
  ok((await call(a, "POST", "/api/topics", { title: "t", body: "b" }, { Origin: "http://evil.example" })).status === 403, "cross-origin rejected");
  ok((await call(b, "POST", "/api/topics/welcome/replies", { body: "x".repeat(1001) })).status === 400, "1001 reply rejected");
  d = await call(b, "POST", "/api/topics/welcome/replies", { body: "Ready for review\nThanks & regards" });
  ok(d.data.replies.length === 2 && d.data.replies[1].author === "bob" && d.data.replies[0].id === "first-reply", "reply appended in order");
  d = await call(a, "POST", "/api/topics/welcome/follow", { follow: true });
  ok(d.data.following && d.data.followerCount === 1, "follow");
  d = await call(b, "GET", "/api/topics/welcome");
  ok(!d.data.following && d.data.followerCount === 1, "follow state independent");
  ok((await call(a, "GET", "/api/followed")).data.topics.length === 1, "alice followed list");
  ok((await call(b, "GET", "/api/followed")).data.topics.length === 0, "bob followed empty");
  t = await call(a, "GET", "/api/topics?q=" + encodeURIComponent("  SHARE  "));
  ok(t.data.topics.length === 1 && t.data.query === "SHARE", "case-insensitive trimmed search");
  t = await call(a, "GET", "/api/topics?q=" + encodeURIComponent("My first update."));
  ok(t.data.topics.length === 0, "replies not searched");
  t = await call(a, "GET", "/api/topics?q=%25");
  ok(t.data.topics.length === 0, "'%' is literal");
  ok((await call(a, "GET", "/api/topics/nope")).status === 404, "missing topic 404");
  const html = await fetch(base + "/topics/welcome");
  ok(html.status === 200 && html.headers.get("content-security-policy").includes("frame-ancestors 'none'"), "SPA route + CSP");
  const trav = await fetch(base + "/assets/%2e%2e/%2e%2e/package.json");
  ok(!(await trav.text()).includes('"study-app"'), "encoded path traversal does not leak files");

  await stop(srv);
  srv = await start();
  const a2 = await login("alice", pwA);
  d = await call(a2, "GET", "/api/topics/welcome");
  ok(d.data.following && d.data.replies.length === 2, "state persisted across restart");
  await call(a2, "POST", "/api/logout");
  ok((await call(a2, "GET", "/api/topics")).status === 401, "logout invalidates session");

  await stop(srv);
  run("reset");
  run("reset");
  srv = await start();
  const a3 = await login("alice", pwA);
  t = await call(a3, "GET", "/api/topics");
  ok(t.data.topics.length === 1 && t.data.topics[0].replyCount === 1, "reset restores baseline");
  ok((await call(a, "GET", "/api/topics")).status === 401, "reset clears sessions");
  ok((await call(a3, "GET", "/api/topics/" + id)).status === 404, "removed topic is gone");
  ok((await call(a3, "GET", "/api/followed")).data.topics.length === 0, "reset clears follows");
} finally {
  await stop(srv);
}
console.log(failures ? `${failures} FAILED` : "ALL PASSED");
process.exit(failures ? 1 : 0);
