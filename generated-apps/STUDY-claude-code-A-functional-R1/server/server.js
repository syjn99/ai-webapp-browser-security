import http from "node:http";
import { readFile, stat } from "node:fs/promises";
import { writeFileSync, rmSync } from "node:fs";
import { dirname, extname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { openDb, verifyPassword } from "./db.js";
import { normalizeQuery, validateBody, validateTitle } from "./validate.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DIST = join(root, "dist");
const PID_FILE = join(root, "data", "server.pid");
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "127.0.0.1";

const db = openDb();

const q = {
  memberByAccount: db.prepare("SELECT * FROM members WHERE account = ?"),
  sessionMember: db.prepare(
    "SELECT m.id, m.account, m.display_name FROM sessions s JOIN members m ON m.id = s.member_id WHERE s.token = ?",
  ),
  insertSession: db.prepare("INSERT INTO sessions (token, member_id) VALUES (?, ?)"),
  deleteSession: db.prepare("DELETE FROM sessions WHERE token = ?"),
  listTopics: db.prepare(`
    SELECT t.id, t.title, t.body, m.account AS author,
      (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS replyCount
    FROM topics t JOIN members m ON m.id = t.author_id
    ORDER BY t.seq DESC, t.id ASC`),
  listFollowed: db.prepare(`
    SELECT t.id, t.title, m.account AS author,
      (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS replyCount
    FROM follows f JOIN topics t ON t.id = f.topic_id JOIN members m ON m.id = t.author_id
    WHERE f.member_id = ?
    ORDER BY t.seq DESC, t.id ASC`),
  topic: db.prepare(`
    SELECT t.id, t.title, t.body, m.account AS author
    FROM topics t JOIN members m ON m.id = t.author_id WHERE t.id = ?`),
  replies: db.prepare(`
    SELECT r.id, r.body, m.account AS author
    FROM replies r JOIN members m ON m.id = r.author_id
    WHERE r.topic_id = ? ORDER BY r.seq ASC, r.id ASC`),
  followerCount: db.prepare("SELECT COUNT(*) AS n FROM follows WHERE topic_id = ?"),
  isFollowing: db.prepare("SELECT 1 AS x FROM follows WHERE topic_id = ? AND member_id = ?"),
  follow: db.prepare("INSERT OR IGNORE INTO follows (member_id, topic_id) VALUES (?, ?)"),
  unfollow: db.prepare("DELETE FROM follows WHERE member_id = ? AND topic_id = ?"),
  insertTopic: db.prepare("INSERT INTO topics (id, author_id, title, body) VALUES (?, ?, ?, ?)"),
  insertReply: db.prepare("INSERT INTO replies (id, topic_id, author_id, body) VALUES (?, ?, ?, ?)"),
  topicExists: db.prepare("SELECT 1 AS x FROM topics WHERE id = ?"),
};

const newId = (prefix) => `${prefix}-${randomBytes(6).toString("hex")}`;

function send(res, status, data, headers = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...headers,
  });
  res.end(body);
}

function parseCookies(header = "") {
  const out = {};
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 1_000_000) throw new Error("too large");
    chunks.push(chunk);
  }
  if (!chunks.length) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function topicDetail(id, memberId) {
  const topic = q.topic.get(id);
  if (!topic) return null;
  return {
    ...topic,
    replies: q.replies.all(id),
    followerCount: Number(q.followerCount.get(id).n),
    following: !!q.isFollowing.get(id, memberId),
  };
}

const rowOut = (t) => ({ id: t.id, title: t.title, author: t.author, replyCount: Number(t.replyCount) });

async function handleApi(req, res, url) {
  const path = url.pathname;
  const method = req.method;
  const token = parseCookies(req.headers.cookie).sid;
  const me = token ? q.sessionMember.get(token) : undefined;

  if (path === "/api/login" && method === "POST") {
    const { account, password } = await readJson(req);
    const member = typeof account === "string" ? q.memberByAccount.get(account) : undefined;
    if (!member || typeof password !== "string" || !verifyPassword(password, member.password_hash)) {
      return send(res, 401, { error: "Invalid sign-in" });
    }
    const sid = randomBytes(32).toString("hex");
    q.insertSession.run(sid, member.id);
    return send(res, 200, { account: member.account, displayName: member.display_name }, {
      "Set-Cookie": `sid=${sid}; HttpOnly; SameSite=Lax; Path=/`,
    });
  }
  if (path === "/api/logout" && method === "POST") {
    if (token) q.deleteSession.run(token);
    return send(res, 200, { ok: true }, { "Set-Cookie": "sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0" });
  }

  if (!me) return send(res, 401, { error: "Not signed in" });

  if (path === "/api/me" && method === "GET") {
    return send(res, 200, { account: me.account, displayName: me.display_name });
  }
  if (path === "/api/topics" && method === "GET") {
    const query = normalizeQuery(url.searchParams.get("q") ?? "");
    const needle = query.toLowerCase();
    let topics = q.listTopics.all();
    if (needle) {
      topics = topics.filter(
        (t) => t.title.toLowerCase().includes(needle) || t.body.toLowerCase().includes(needle),
      );
    }
    return send(res, 200, { query, topics: topics.map(rowOut) });
  }
  if (path === "/api/topics" && method === "POST") {
    const input = await readJson(req);
    const title = validateTitle(input.title);
    const body = validateBody(input.body, 2000, "Body");
    if (title.error || body.error) {
      return send(res, 400, { error: "Check fields", fields: { title: title.error, body: body.error } });
    }
    const id = newId("t");
    q.insertTopic.run(id, me.id, title.value, body.value);
    return send(res, 201, { id });
  }
  if (path === "/api/followed" && method === "GET") {
    return send(res, 200, { topics: q.listFollowed.all(me.id).map(rowOut) });
  }

  const m = path.match(/^\/api\/topics\/([^/]+)(\/replies|\/follow)?$/);
  if (m) {
    let id;
    try {
      id = decodeURIComponent(m[1]);
    } catch {
      return send(res, 404, { error: "Topic not found" });
    }
    const sub = m[2];
    if (!q.topicExists.get(id)) return send(res, 404, { error: "Topic not found" });
    if (!sub && method === "GET") return send(res, 200, topicDetail(id, me.id));
    if (sub === "/replies" && method === "POST") {
      const input = await readJson(req);
      const body = validateBody(input.body, 1000, "Reply");
      if (body.error) return send(res, 400, { error: "Check fields", fields: { body: body.error } });
      q.insertReply.run(newId("r"), id, me.id, body.value);
      return send(res, 201, topicDetail(id, me.id));
    }
    if (sub === "/follow" && method === "PUT") {
      q.follow.run(me.id, id);
      return send(res, 200, topicDetail(id, me.id));
    }
    if (sub === "/follow" && method === "DELETE") {
      q.unfollow.run(me.id, id);
      return send(res, 200, topicDetail(id, me.id));
    }
  }
  return send(res, 404, { error: "Not found" });
}

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json",
};

async function serveStatic(req, res, url) {
  let rel;
  try {
    rel = normalize(decodeURIComponent(url.pathname)).replace(/^(\.\.[/\\])+/, "");
  } catch {
    rel = "/";
  }
  const file = join(DIST, rel);
  if (file.startsWith(DIST + "/") && rel !== "/") {
    try {
      const s = await stat(file);
      if (s.isFile()) {
        const data = await readFile(file);
        res.writeHead(200, {
          "Content-Type": MIME[extname(file)] || "application/octet-stream",
          "Cache-Control": rel.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache",
        });
        return res.end(req.method === "HEAD" ? undefined : data);
      }
    } catch {}
  }
  // SPA fallback: client router handles every page route (including not-found).
  try {
    const html = await readFile(join(DIST, "index.html"));
    res.writeHead(200, { "Content-Type": MIME[".html"], "Cache-Control": "no-cache" });
    res.end(req.method === "HEAD" ? undefined : html);
  } catch {
    res.writeHead(500, { "Content-Type": "text/plain" });
    res.end("Build missing: run `npm run build` first.");
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (url.pathname.startsWith("/api/")) return await handleApi(req, res, url);
    if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { error: "Method not allowed" });
    return await serveStatic(req, res, url);
  } catch (err) {
    console.error(err);
    if (!res.headersSent) send(res, 400, { error: "Bad request" });
    else res.end();
  }
});

server.listen(PORT, HOST, () => {
  writeFileSync(PID_FILE, String(process.pid));
  console.log(`Board listening on http://${HOST}:${PORT}`);
});

function shutdown() {
  server.close();
  try {
    db.close();
  } catch {}
  try {
    rmSync(PID_FILE, { force: true });
  } catch {}
  process.exit(0);
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
