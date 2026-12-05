// Production server: JSON API + static files from dist/. Node built-ins only.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { openDb, verifyPassword, newId, PID_PATH, DIST_DIR } from "./db.js";
import {
  checkTitle,
  checkBody,
  normalizeQuery,
  TOPIC_BODY_MAX,
  REPLY_BODY_MAX,
} from "../src/shared/validate.js";

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "127.0.0.1";
const COOKIE = "board_sid";

const db = openDb();

// ---------- data access ----------
const q = {
  memberByAccount: db.prepare("SELECT * FROM members WHERE account = ?"),
  sessionMember: db.prepare(
    "SELECT m.id, m.account, m.display_name FROM sessions s JOIN members m ON m.id = s.member_id WHERE s.token = ?",
  ),
  insertSession: db.prepare("INSERT INTO sessions (token, member_id) VALUES (?, ?)"),
  deleteSession: db.prepare("DELETE FROM sessions WHERE token = ?"),
  listTopics: db.prepare(`
    SELECT t.id, t.title, t.body, t.seq, m.account AS author,
      (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS replyCount
    FROM topics t JOIN members m ON m.id = t.author_id
    ORDER BY t.seq DESC, t.id ASC`),
  listFollowed: db.prepare(`
    SELECT t.id, t.title, t.seq, m.account AS author,
      (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS replyCount
    FROM follows f JOIN topics t ON t.id = f.topic_id JOIN members m ON m.id = t.author_id
    WHERE f.member_id = ?
    ORDER BY t.seq DESC, t.id ASC`),
  topic: db.prepare(
    "SELECT t.id, t.title, t.body, m.account AS author FROM topics t JOIN members m ON m.id = t.author_id WHERE t.id = ?",
  ),
  replies: db.prepare(`
    SELECT r.id, r.body, m.account AS author FROM replies r JOIN members m ON m.id = r.author_id
    WHERE r.topic_id = ? ORDER BY r.seq ASC, r.id ASC`),
  followerCount: db.prepare("SELECT COUNT(*) AS c FROM follows WHERE topic_id = ?"),
  isFollowing: db.prepare("SELECT 1 AS x FROM follows WHERE topic_id = ? AND member_id = ?"),
  follow: db.prepare("INSERT OR IGNORE INTO follows (member_id, topic_id) VALUES (?, ?)"),
  unfollow: db.prepare("DELETE FROM follows WHERE member_id = ? AND topic_id = ?"),
  insertTopic: db.prepare("INSERT INTO topics (id, author_id, title, body) VALUES (?, ?, ?, ?)"),
  insertReply: db.prepare("INSERT INTO replies (id, topic_id, author_id, body) VALUES (?, ?, ?, ?)"),
};

function topicDetail(id, memberId) {
  const t = q.topic.get(id);
  if (!t) return null;
  return {
    id: t.id,
    title: t.title,
    body: t.body,
    author: t.author,
    following: !!q.isFollowing.get(id, memberId),
    followerCount: Number(q.followerCount.get(id).c),
    replies: q.replies.all(id).map((r) => ({ id: r.id, body: r.body, author: r.author })),
  };
}

const row = (t) => ({ id: t.id, title: t.title, author: t.author, replyCount: Number(t.replyCount) });

// ---------- http helpers ----------
function send(res, status, data, headers = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...headers,
  });
  res.end(body);
}

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > 1_000_000) {
        reject(new Error("too large"));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {});
      } catch {
        resolve(null);
      }
    });
    req.on("error", reject);
  });
}

function currentMember(req) {
  const token = parseCookies(req)[COOKIE];
  if (!token) return null;
  return q.sessionMember.get(token) || null;
}

const memberJson = (m) => ({ id: m.id, account: m.account, displayName: m.display_name });

// ---------- API ----------
async function api(req, res, url) {
  const p = url.pathname;
  const method = req.method;

  if (p === "/api/login" && method === "POST") {
    const body = (await readJson(req)) || {};
    const m = typeof body.account === "string" ? q.memberByAccount.get(body.account) : null;
    if (!m || typeof body.password !== "string" || !verifyPassword(body.password, m.password_hash)) {
      return send(res, 401, { error: "Invalid sign-in" });
    }
    const token = crypto.randomBytes(32).toString("hex");
    q.insertSession.run(token, m.id);
    return send(res, 200, { member: memberJson(m) }, {
      "Set-Cookie": `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax`,
    });
  }

  if (p === "/api/logout" && method === "POST") {
    const token = parseCookies(req)[COOKIE];
    if (token) q.deleteSession.run(token);
    return send(res, 200, { ok: true }, {
      "Set-Cookie": `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
    });
  }

  const me = currentMember(req);
  if (p === "/api/me" && method === "GET") {
    return send(res, 200, { member: me ? memberJson(me) : null });
  }
  if (!me) return send(res, 401, { error: "Not signed in" });

  if (p === "/api/topics" && method === "GET") {
    const query = normalizeQuery(url.searchParams.get("q") || "");
    const needle = query.toLowerCase();
    let topics = q.listTopics.all();
    if (needle) {
      topics = topics.filter(
        (t) => t.title.toLowerCase().includes(needle) || t.body.toLowerCase().includes(needle),
      );
    }
    return send(res, 200, { query, topics: topics.map(row) });
  }

  if (p === "/api/topics" && method === "POST") {
    const body = await readJson(req);
    if (!body) return send(res, 400, { error: "Check fields", fields: {} });
    const t = checkTitle(body.title);
    const b = checkBody(body.body, TOPIC_BODY_MAX);
    if (t.error || b.error) {
      return send(res, 400, { error: "Check fields", fields: { title: t.error, body: b.error } });
    }
    const id = newId("t");
    q.insertTopic.run(id, me.id, t.value, b.value);
    return send(res, 201, { topic: topicDetail(id, me.id) });
  }

  if (p === "/api/followed" && method === "GET") {
    return send(res, 200, { topics: q.listFollowed.all(me.id).map(row) });
  }

  let m;
  if ((m = p.match(/^\/api\/topics\/([^/]+)$/)) && method === "GET") {
    const d = topicDetail(decodeURIComponent(m[1]), me.id);
    return d ? send(res, 200, { topic: d }) : send(res, 404, { error: "Topic not found" });
  }

  if ((m = p.match(/^\/api\/topics\/([^/]+)\/replies$/)) && method === "POST") {
    const topicId = decodeURIComponent(m[1]);
    if (!q.topic.get(topicId)) return send(res, 404, { error: "Topic not found" });
    const body = await readJson(req);
    const b = checkBody(body ? body.body : "", REPLY_BODY_MAX);
    if (b.error) return send(res, 400, { error: "Check fields", fields: { body: b.error } });
    q.insertReply.run(newId("r"), topicId, me.id, b.value);
    return send(res, 201, { topic: topicDetail(topicId, me.id) });
  }

  if ((m = p.match(/^\/api\/topics\/([^/]+)\/follow$/)) && method === "POST") {
    const topicId = decodeURIComponent(m[1]);
    if (!q.topic.get(topicId)) return send(res, 404, { error: "Topic not found" });
    const body = (await readJson(req)) || {};
    if (body.follow) q.follow.run(me.id, topicId);
    else q.unfollow.run(me.id, topicId);
    return send(res, 200, { topic: topicDetail(topicId, me.id) });
  }

  return send(res, 404, { error: "Not found" });
}

// ---------- static ----------
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json",
  ".woff2": "font/woff2",
};

function serveStatic(req, res, url) {
  let rel;
  try {
    rel = decodeURIComponent(url.pathname);
  } catch {
    rel = "/";
  }
  const file = path.normalize(path.join(DIST_DIR, rel));
  if (file.startsWith(DIST_DIR + path.sep) && fs.existsSync(file) && fs.statSync(file).isFile()) {
    res.writeHead(200, {
      "Content-Type": TYPES[path.extname(file)] || "application/octet-stream",
      "Cache-Control": rel.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache",
    });
    return fs.createReadStream(file).pipe(res);
  }
  const index = path.join(DIST_DIR, "index.html");
  if (!fs.existsSync(index)) {
    res.writeHead(500, { "Content-Type": "text/plain" });
    return res.end("dist/index.html missing: run `npm run build` first");
  }
  // SPA fallback: client router renders the route (including "Page not found").
  res.writeHead(200, { "Content-Type": TYPES[".html"], "Cache-Control": "no-cache" });
  fs.createReadStream(index).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (url.pathname.startsWith("/api/")) return await api(req, res, url);
    if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { error: "Method not allowed" });
    return serveStatic(req, res, url);
  } catch (e) {
    console.error(e);
    if (!res.headersSent) send(res, 500, { error: "Server error" });
    else res.end();
  }
});

server.listen(PORT, HOST, () => {
  fs.writeFileSync(PID_PATH, String(process.pid));
  console.log(`Discussion board listening on http://${HOST}:${PORT} (pid ${process.pid})`);
});

function shutdown() {
  server.close();
  server.closeAllConnections?.();
  try {
    db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    db.close();
  } catch {}
  try {
    if (fs.readFileSync(PID_PATH, "utf8").trim() === String(process.pid)) fs.rmSync(PID_PATH);
  } catch {}
  process.exit(0);
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
