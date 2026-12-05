// API smoke test. WARNING: resets the data store. Run with the app stopped and built:
//   npm run build && node tests/smoke.mjs
import { execFileSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const dir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const env = { ...process.env, FIXTURE_ALICE_PASSWORD: "smoke-a", FIXTURE_BOB_PASSWORD: "smoke-b", PORT: "3999" };
const run = (s) => execFileSync(process.execPath, [`server/${s}.js`], { cwd: dir, env, encoding: "utf8" }).trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const B = "http://127.0.0.1:3999";
const assert = (c, m) => {
  if (!c) {
    console.error("FAIL", m);
    process.exitCode = 1;
  } else console.log("ok  ", m);
};

try {
  execFileSync(process.execPath, ["server/reset.js"], { cwd: dir, env: { PATH: process.env.PATH }, stdio: "pipe" });
  assert(false, "reset without env fails");
} catch {
  assert(true, "reset without env fails");
}
console.log(run("reset"));
console.log(run("reset"));
run("start-bg");
await sleep(800);

async function login(account, password) {
  const r = await fetch(B + "/api/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ account, password }),
  });
  return { status: r.status, cookie: r.headers.get("set-cookie")?.split(";")[0] };
}
const call = async (cookie, method, path, body) => {
  const r = await fetch(B + path, {
    method,
    headers: { cookie, "content-type": "application/json" },
    body: body && JSON.stringify(body),
  });
  return { status: r.status, data: await r.json() };
};

try {
  assert((await login("alice", "wrong")).status === 401, "bad password rejected");
  const a = (await login("alice", "smoke-a")).cookie;
  let r = await call(a, "GET", "/api/topics");
  assert(r.data.topics.length === 1 && r.data.topics[0].replyCount === 1, "seed list");
  r = await call(a, "POST", "/api/topics", { title: "  Local update  ", body: "First line\r\nSecond line & notes" });
  const id = r.data.id;
  assert(r.status === 201, "create topic");
  r = await call(a, "GET", "/api/topics/" + id);
  assert(r.data.title === "Local update" && r.data.body === "First line\nSecond line & notes", "normalized title/body");
  for (const [t, b] of [["", "x"], ["x", ""], ["x", " \t\n "], ["x".repeat(81), "x"], ["x", "x".repeat(2001)]])
    assert((await call(a, "POST", "/api/topics", { title: t, body: b })).status === 400, `invalid ${t.length}/${b.length}`);
  assert((await call(a, "POST", "/api/topics", { title: "x".repeat(80), body: "é".repeat(2000) })).status === 201, "limits ok");
  assert((await call(a, "POST", "/api/topics/welcome/replies", { body: "x".repeat(1001) })).status === 400, "reply over limit");
  r = await call(a, "GET", "/api/topics?q=" + encodeURIComponent("  SECOND line "));
  assert(r.data.topics.length === 1 && r.data.query === "SECOND line", "search");
  r = await call(a, "GET", "/api/topics?q=" + encodeURIComponent("My first update."));
  assert(r.data.topics.length === 0, "replies excluded from search");
  r = await call(a, "PUT", "/api/topics/welcome/follow");
  assert(r.data.following && r.data.followerCount === 1, "follow");
  assert((await call(a, "GET", "/api/topics/nope")).status === 404, "missing topic 404");

  console.log(run("stop"));
  run("start-bg");
  await sleep(800);
  const b = (await login("bob", "smoke-b")).cookie;
  r = await call(b, "GET", "/api/topics/welcome");
  assert(r.data.followerCount === 1 && !r.data.following, "persisted after restart");
  console.log(run("stop"));
  console.log(run("reset"));
  run("start-bg");
  await sleep(800);
  const b2 = (await login("bob", "smoke-b")).cookie;
  r = await call(b2, "GET", "/api/topics");
  assert(r.data.topics.length === 1 && r.data.topics[0].id === "welcome", "reset leaves only seed");
  assert((await call(b2, "GET", "/api/topics/" + id)).status === 404, "removed topic 404");
  r = await call(b2, "GET", "/api/topics/welcome");
  assert(r.data.followerCount === 0 && r.data.replies.length === 1, "reset follows/replies");
  assert((await call(b, "GET", "/api/me")).status === 401, "old sessions cleared");
  const page = await fetch(B + "/topics/welcome");
  assert(page.status === 200 && (await page.text()).includes('id="root"'), "SPA route served");
} finally {
  console.log(run("stop"));
}
