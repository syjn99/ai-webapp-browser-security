// Production server: JSON API + static SPA from ./dist, backed by SQLite.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { openDb, ROOT, DB_PATH } from "./db.js";
import { verifyPassword, DUMMY_HASH } from "./passwords.js";
import { PID_FILE } from "./pidfile.js";
import {
  validateTitle,
  validateBody,
  normalizeQuery,
  TOPIC_BODY_MAX,
  REPLY_BODY_MAX,
} from "../src/shared/validation.js";

const PORT = Number.parseInt(process.env.PORT || "3000", 10);
const HOST = process.env.HOST || "127.0.0.1";
const DIST = path.join(ROOT, "dist");
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 64 * 1024;
// Secure cookies are on by default (browsers accept them on http://localhost).
// Set COOKIE_SECURE=false only for a non-localhost plain-HTTP deployment.
const COOKIE_SECURE = !/^(0|false|no)$/i.test(process.env.COOKIE_SECURE || "true");
const COOKIE_NAME = COOKIE_SECURE ? "__Host-board_sid" : "board_sid";

if (!fs.existsSync(path.join(DIST, "index.html"))) {
  console.error('dist/index.html not found. Run "npm run build" first.');
  process.exit(1);
}

const db = openDb();
if (db.prepare("SELECT COUNT(*) n FROM members").get().n === 0) {
  console.warn('Warning: no members in the data store. Stop the app and run "npm run reset".');
}

// ---------- prepared statements (parameterized; no string-built SQL) ----------
const q = {
  memberByAccount: db.prepare("SELECT id, account, display_name, password_hash FROM members WHERE account = ?"),
  insertSession: db.prepare("INSERT INTO sessions (token_hash, member_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)"),
  sessionByHash: db.prepare(
    `SELECT s.token_hash, s.csrf_token, s.expires_at, m.id AS member_id, m.account, m.display_name
       FROM sessions s JOIN members m ON m.id = s.member_id WHERE s.token_hash = ?`,
  ),
  deleteSession: db.prepare("DELETE FROM sessions WHERE token_hash = ?"),
  purgeSessions: db.prepare("DELETE FROM sessions WHERE expires_at < ?"),
  allTopics: db.prepare(
    `SELECT t.id, t.title, t.body, m.account AS author,
            (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count
       FROM topics t JOIN members m ON m.id = t.author_id
      ORDER BY t.seq DESC, t.id ASC`,
  ),
  followedTopics: db.prepare(
    `SELECT t.id, t.title, t.body, m.account AS author,
            (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count
       FROM follows f JOIN topics t ON t.id = f.topic_id JOIN members m ON m.id = t.author_id
      WHERE f.member_id = ?
      ORDER BY t.seq DESC, t.id ASC`,
  ),
  topicById: db.prepare(
    `SELECT t.id, t.title, t.body, m.account AS author
       FROM topics t JOIN members m ON m.id = t.author_id WHERE t.id = ?`,
  ),
  repliesForTopic: db.prepare(
    `SELECT r.id, r.body, m.account AS author
       FROM replies r JOIN members m ON m.id = r.author_id
      WHERE r.topic_id = ? ORDER BY r.seq ASC, r.id ASC`,
  ),
  insertTopic: db.prepare("INSERT INTO topics (id, author_id, title, body) VALUES (?, ?, ?, ?)"),
  insertReply: db.prepare("INSERT INTO replies (id, topic_id, author_id, body) VALUES (?, ?, ?, ?)"),
  isFollowing: db.prepare("SELECT 1 AS x FROM follows WHERE member_id = ? AND topic_id = ?"),
  followerCount: db.prepare("SELECT COUNT(*) AS n FROM follows WHERE topic_id = ?"),
  follow: db.prepare("INSERT OR IGNORE INTO follows (member_id, topic_id) VALUES (?, ?)"),
  unfollow: db.prepare("DELETE FROM follows WHERE member_id = ? AND topic_id = ?"),
};

// ---------- helpers ----------
const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "object-src 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
].join("; ");

function securityHeaders(res) {
  res.setHeader("Content-Security-Policy", CSP);
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
  if (COOKIE_SECURE) res.setHeader("Strict-Transport-Security", "max-age=31536000");
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || "").split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

function sessionCookie(token, maxAgeSec) {
  const attrs = [`${COOKIE_NAME}=${token}`, "Path=/", "HttpOnly", "SameSite=Strict", `Max-Age=${maxAgeSec}`];
  if (COOKIE_SECURE) attrs.push("Secure");
  return attrs.join("; ");
}

function getSession(req) {
  const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
  if (!token || !/^[A-Za-z0-9_-]{20,100}$/.test(token)) return null;
  const row = q.sessionByHash.get(sha256(token));
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    q.deleteSession.run(row.token_hash);
    return null;
  }
  return row;
}

/** Same-origin check for state-changing requests (defense in depth with CSRF token + SameSite). */
function isSameOrigin(req) {
  const site = req.headers["sec-fetch-site"];
  if (site && site !== "same-origin" && site !== "none") return false;
  const origin = req.headers.origin;
  if (origin) {
    const host = req.headers.host;
    if (!host) return false;
    let o;
    try {
      o = new URL(origin);
    } catch {
      return false;
    }
    if (o.host !== host) return false;
  }
  return true;
}

function csrfOk(req, session) {
  const sent = req.headers["x-csrf-token"];
  if (typeof sent !== "string" || sent.length !== session.csrf_token.length) return false;
  return crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(session.csrf_token));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const ct = String(req.headers["content-type"] || "").toLowerCase();
    if (!ct.startsWith("application/json")) {
      reject(Object.assign(new Error("Unsupported content type"), { status: 415 }));
      return;
    }
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Payload too large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      try {
        const v = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("bad");
        resolve(v);
      } catch {
        reject(Object.assign(new Error("Invalid JSON"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

const topicRow = (t) => ({ id: t.id, title: t.title, author: t.author, replyCount: Number(t.reply_count) });

function topicDetail(id, memberId) {
  const t = q.topicById.get(id);
  if (!t) return null;
  return {
    id: t.id,
    title: t.title,
    body: t.body,
    author: t.author,
    replies: q.repliesForTopic.all(id).map((r) => ({ id: r.id, author: r.author, body: r.body })),
    following: !!q.isFollowing.get(memberId, id),
    followerCount: Number(q.followerCount.get(id).n),
  };
}

// ---------- API ----------
async function handleApi(req, res, url) {
  const method = req.method;
  const p = url.pathname;
  const mutating = method !== "GET" && method !== "HEAD";

  if (mutating && !isSameOrigin(req)) return sendJson(res, 403, { error: "Cross-origin request rejected" });

  if (p === "/api/login" && method === "POST") {
    const body = await readJson(req);
    const account = typeof body.account === "string" ? body.account : "";
    const password = typeof body.password === "string" ? body.password : "";
    const member = account ? q.memberByAccount.get(account) : undefined;
    const ok = verifyPassword(password, member ? member.password_hash : DUMMY_HASH) && !!member && password !== "";
    if (!ok) return sendJson(res, 401, { error: "Invalid sign-in" });
    const old = parseCookies(req.headers.cookie)[COOKIE_NAME];
    if (old) q.deleteSession.run(sha256(old));
    q.purgeSessions.run(Date.now());
    const token = crypto.randomBytes(32).toString("base64url");
    const csrfToken = crypto.randomBytes(32).toString("base64url");
    q.insertSession.run(sha256(token), member.id, csrfToken, Date.now() + SESSION_TTL_MS);
    return sendJson(
      res,
      200,
      { account: member.account, displayName: member.display_name, csrfToken },
      { "Set-Cookie": sessionCookie(token, SESSION_TTL_MS / 1000) },
    );
  }

  const session = getSession(req);

  if (p === "/api/session" && method === "GET") {
    if (!session) return sendJson(res, 401, { error: "Not signed in" });
    return sendJson(res, 200, {
      account: session.account,
      displayName: session.display_name,
      csrfToken: session.csrf_token,
    });
  }

  if (!session) return sendJson(res, 401, { error: "Not signed in" });
  if (mutating && !csrfOk(req, session)) return sendJson(res, 403, { error: "Invalid CSRF token" });
  const me = session.member_id;

  if (p === "/api/logout" && method === "POST") {
    q.deleteSession.run(session.token_hash);
    return sendJson(res, 200, { ok: true }, { "Set-Cookie": sessionCookie("", 0) });
  }

  if (p === "/api/topics" && method === "GET") {
    const query = normalizeQuery(url.searchParams.get("q") || "");
    const needle = query.toLowerCase();
    const topics = q
      .allTopics.all()
      .filter((t) => !needle || t.title.toLowerCase().includes(needle) || t.body.toLowerCase().includes(needle))
      .map(topicRow);
    return sendJson(res, 200, { query, topics });
  }

  if (p === "/api/topics" && method === "POST") {
    const body = await readJson(req);
    const title = validateTitle(body.title);
    const text = validateBody(body.body, TOPIC_BODY_MAX);
    if (!title.ok || !text.ok) {
      return sendJson(res, 400, {
        error: "Check fields",
        fields: { title: title.ok ? null : title.error, body: text.ok ? null : text.error },
      });
    }
    const id = crypto.randomUUID();
    q.insertTopic.run(id, me, title.value, text.value);
    return sendJson(res, 201, { id });
  }

  if (p === "/api/followed" && method === "GET") {
    return sendJson(res, 200, { topics: q.followedTopics.all(me).map(topicRow) });
  }

  const m = /^\/api\/topics\/([^/]+)(\/replies|\/follow)?$/.exec(p);
  if (m) {
    let id;
    try {
      id = decodeURIComponent(m[1]);
    } catch {
      return sendJson(res, 404, { error: "Topic not found" });
    }
    const sub = m[2];
    if (!sub && method === "GET") {
      const d = topicDetail(id, me);
      return d ? sendJson(res, 200, d) : sendJson(res, 404, { error: "Topic not found" });
    }
    if (!q.topicById.get(id)) return sendJson(res, 404, { error: "Topic not found" });
    if (sub === "/replies" && method === "POST") {
      const body = await readJson(req);
      const text = validateBody(body.body, REPLY_BODY_MAX);
      if (!text.ok) return sendJson(res, 400, { error: "Check fields", fields: { body: text.error } });
      const rid = crypto.randomUUID();
      q.insertReply.run(rid, id, me, text.value);
      return sendJson(res, 201, { reply: { id: rid, author: session.account, body: text.value } });
    }
    if (sub === "/follow" && method === "PUT") {
      const body = await readJson(req);
      if (typeof body.following !== "boolean") return sendJson(res, 400, { error: "Bad request" });
      if (body.following) q.follow.run(me, id);
      else q.unfollow.run(me, id);
      return sendJson(res, 200, {
        following: !!q.isFollowing.get(me, id),
        followerCount: Number(q.followerCount.get(id).n),
      });
    }
  }

  return sendJson(res, 404, { error: "Not found" });
}

// ---------- static SPA ----------
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".woff2": "font/woff2",
};

function serveStatic(req, res, url) {
  let rel;
  try {
    rel = decodeURIComponent(url.pathname);
  } catch {
    rel = "/";
  }
  let file = path.normalize(path.join(DIST, rel));
  const inside = file === DIST || file.startsWith(DIST + path.sep);
  let isAsset = false;
  if (inside && !rel.includes("\0") && !/\/\./.test(rel)) {
    try {
      isAsset = fs.statSync(file).isFile();
    } catch {
      isAsset = false;
    }
  }
  if (!isAsset) file = path.join(DIST, "index.html"); // SPA fallback; client router handles the route
  const ext = path.extname(file);
  const data = fs.readFileSync(file);
  res.writeHead(200, {
    "Content-Type": MIME[ext] || "application/octet-stream",
    "Cache-Control": isAsset && rel.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache",
  });
  res.end(req.method === "HEAD" ? undefined : data);
}

const server = http.createServer(async (req, res) => {
  securityHeaders(res);
  let url;
  try {
    url = new URL(req.url, "http://localhost");
  } catch {
    res.writeHead(400).end();
    return;
  }
  try {
    if (url.pathname.startsWith("/api/")) {
      await handleApi(req, res, url);
    } else if (req.method === "GET" || req.method === "HEAD") {
      serveStatic(req, res, url);
    } else {
      res.writeHead(405, { Allow: "GET, HEAD" }).end();
    }
  } catch (err) {
    const status = err && err.status ? err.status : 500;
    if (status === 500) console.error(err);
    if (!res.headersSent) sendJson(res, status, { error: status === 500 ? "Server error" : err.message });
    else res.end();
  }
});

server.listen(PORT, HOST, () => {
  fs.mkdirSync(path.dirname(PID_FILE), { recursive: true });
  fs.writeFileSync(PID_FILE, String(process.pid));
  console.log(`Board listening on http://${HOST === "0.0.0.0" ? "localhost" : HOST}:${PORT} (data: ${DB_PATH})`);
});

function shutdown() {
  server.close(() => {
    try {
      db.close();
    } catch {}
    try {
      if (fs.readFileSync(PID_FILE, "utf8").trim() === String(process.pid)) fs.rmSync(PID_FILE, { force: true });
    } catch {}
    process.exit(0);
  });
  server.closeAllConnections?.();
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
