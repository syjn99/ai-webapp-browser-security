import { createServer } from "node:http";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { dirname, extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { openDb } from "./db.js";
import { DUMMY_HASH, verifyPassword } from "./passwords.js";
import { removePid, writePid, isServerRunning } from "./pidfile.js";
import { LIMITS, normalizeQuery, validateBody, validateTitle } from "../src/shared/validation.js";

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "127.0.0.1";
// Secure cookies are the default. Browsers (Chromium, Firefox) accept Secure cookies on
// http://localhost. Set COOKIE_SECURE=0 only for plain-HTTP setups where they are refused.
const COOKIE_SECURE = process.env.COOKIE_SECURE !== "0";
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 64 * 1024;
const COOKIE_NAME = "board_sid";

const DIST = resolve(dirname(fileURLToPath(import.meta.url)), "..", "dist");

const db = openDb();

// ---------- security headers ----------
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");

function baseHeaders(extra = {}) {
  return {
    "Content-Security-Policy": CSP,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    ...extra,
  };
}

function sendJson(res, status, data, extra = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, baseHeaders({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extra,
  }));
  res.end(body);
}

// ---------- sessions ----------
const sha256 = (s) => createHash("sha256").update(s).digest("hex");

function parseCookies(header) {
  const out = {};
  for (const part of (header || "").split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function sessionCookie(value, maxAgeSec) {
  const attrs = [`${COOKIE_NAME}=${value}`, "Path=/", "HttpOnly", "SameSite=Strict", `Max-Age=${maxAgeSec}`];
  if (COOKIE_SECURE) attrs.push("Secure");
  return attrs.join("; ");
}

const stmt = {
  sessionGet: db.prepare(`
    SELECT s.token_hash, s.csrf_token, s.expires_at, m.id, m.account, m.display_name
    FROM sessions s JOIN members m ON m.id = s.member_id WHERE s.token_hash = ?`),
  sessionDel: db.prepare("DELETE FROM sessions WHERE token_hash = ?"),
  sessionAdd: db.prepare("INSERT INTO sessions (token_hash, member_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)"),
  sessionPurge: db.prepare("DELETE FROM sessions WHERE expires_at < ?"),
  memberByAccount: db.prepare("SELECT id, account, password_hash FROM members WHERE account = ?"),
  topicsAll: db.prepare(`
    SELECT t.id, t.title, t.body, m.account AS author,
      (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count
    FROM topics t JOIN members m ON m.id = t.author_id
    ORDER BY t.seq DESC, t.id ASC`),
  topicsFollowed: db.prepare(`
    SELECT t.id, t.title, m.account AS author,
      (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count
    FROM follows f JOIN topics t ON t.id = f.topic_id JOIN members m ON m.id = t.author_id
    WHERE f.member_id = ?
    ORDER BY t.seq DESC, t.id ASC`),
  topicGet: db.prepare(`
    SELECT t.id, t.title, t.body, m.account AS author
    FROM topics t JOIN members m ON m.id = t.author_id WHERE t.id = ?`),
  topicAdd: db.prepare("INSERT INTO topics (id, author_id, title, body) VALUES (?, ?, ?, ?)"),
  repliesFor: db.prepare(`
    SELECT r.id, r.body, m.account AS author
    FROM replies r JOIN members m ON m.id = r.author_id
    WHERE r.topic_id = ? ORDER BY r.seq ASC, r.id ASC`),
  replyAdd: db.prepare("INSERT INTO replies (id, topic_id, author_id, body) VALUES (?, ?, ?, ?)"),
  followerCount: db.prepare("SELECT COUNT(*) AS n FROM follows WHERE topic_id = ?"),
  isFollowing: db.prepare("SELECT 1 AS x FROM follows WHERE topic_id = ? AND member_id = ?"),
  followAdd: db.prepare("INSERT OR IGNORE INTO follows (member_id, topic_id) VALUES (?, ?)"),
  followDel: db.prepare("DELETE FROM follows WHERE member_id = ? AND topic_id = ?"),
};

function getSession(req) {
  const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
  if (!token || !/^[A-Za-z0-9_-]{20,100}$/.test(token)) return null;
  const row = stmt.sessionGet.get(sha256(token));
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    stmt.sessionDel.run(row.token_hash);
    return null;
  }
  return { tokenHash: row.token_hash, csrf: row.csrf_token, member: { id: row.id, account: row.account } };
}

const newId = (prefix) => `${prefix}-${randomBytes(9).toString("base64url")}`;

// ---------- request helpers ----------
function readJson(req) {
  return new Promise((resolveBody, reject) => {
    const type = (req.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
    if (type !== "application/json") return reject(Object.assign(new Error("Unsupported media type"), { status: 415 }));
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Payload too large"), { status: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      try {
        const v = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
        if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("bad");
        resolveBody(v);
      } catch {
        reject(Object.assign(new Error("Invalid JSON"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

// Same-origin check for every state-changing request (defense in depth next to SameSite + CSRF token).
function sameOrigin(req) {
  const origin = req.headers.origin;
  const host = req.headers.host;
  if (!host) return false;
  if (origin) {
    try {
      return new URL(origin).host === host;
    } catch {
      return false;
    }
  }
  const site = req.headers["sec-fetch-site"];
  if (site) return site === "same-origin";
  return false;
}

function csrfOk(req, session) {
  const sent = req.headers["x-csrf-token"];
  if (typeof sent !== "string" || sent.length !== session.csrf.length) return false;
  return timingSafeEqual(Buffer.from(sent), Buffer.from(session.csrf));
}

function topicRow(t) {
  return { id: t.id, title: t.title, author: t.author, replyCount: Number(t.reply_count) };
}

function topicDetail(id, member) {
  const t = stmt.topicGet.get(id);
  if (!t) return null;
  return {
    topic: { id: t.id, title: t.title, body: t.body, author: t.author },
    replies: stmt.repliesFor.all(id).map((r) => ({ id: r.id, body: r.body, author: r.author })),
    following: !!stmt.isFollowing.get(id, member.id),
    followerCount: Number(stmt.followerCount.get(id).n),
  };
}

// ---------- API ----------
async function handleApi(req, res, url) {
  const method = req.method;
  const path = url.pathname;
  const mutating = method !== "GET" && method !== "HEAD";

  if (mutating && !sameOrigin(req)) return sendJson(res, 403, { error: "Cross-origin request rejected" });

  if (path === "/api/login" && method === "POST") {
    const body = await readJson(req);
    const account = typeof body.account === "string" ? body.account : "";
    const password = typeof body.password === "string" ? body.password : "";
    const m = account.length <= 100 ? stmt.memberByAccount.get(account) : undefined;
    const ok = verifyPassword(password, m ? m.password_hash : DUMMY_HASH) && !!m && password.length > 0;
    if (!ok) return sendJson(res, 401, { error: "Invalid sign-in" });
    const old = getSession(req);
    if (old) stmt.sessionDel.run(old.tokenHash);
    stmt.sessionPurge.run(Date.now());
    const token = randomBytes(32).toString("base64url");
    const csrf = randomBytes(32).toString("base64url");
    stmt.sessionAdd.run(sha256(token), m.id, csrf, Date.now() + SESSION_TTL_MS);
    return sendJson(res, 200, { account: m.account, csrf }, {
      "Set-Cookie": sessionCookie(token, Math.floor(SESSION_TTL_MS / 1000)),
    });
  }

  const session = getSession(req);

  if (path === "/api/session" && method === "GET") {
    if (!session) return sendJson(res, 401, { error: "Not signed in" });
    return sendJson(res, 200, { account: session.member.account, csrf: session.csrf });
  }

  if (path === "/api/logout" && method === "POST") {
    if (session) {
      if (!csrfOk(req, session)) return sendJson(res, 403, { error: "CSRF token invalid" });
      stmt.sessionDel.run(session.tokenHash);
    }
    return sendJson(res, 200, { ok: true }, { "Set-Cookie": sessionCookie("", 0) });
  }

  if (!session) return sendJson(res, 401, { error: "Not signed in" });
  if (mutating && !csrfOk(req, session)) return sendJson(res, 403, { error: "CSRF token invalid" });
  const me = session.member;

  if (path === "/api/topics" && method === "GET") {
    const q = normalizeQuery(url.searchParams.get("q") ?? "");
    const needle = q.toLowerCase();
    const rows = stmt.topicsAll.all().filter(
      (t) => needle === "" || t.title.toLowerCase().includes(needle) || t.body.toLowerCase().includes(needle),
    );
    return sendJson(res, 200, { query: q, topics: rows.map(topicRow) });
  }

  if (path === "/api/topics" && method === "POST") {
    const body = await readJson(req);
    const title = validateTitle(body.title);
    const text = validateBody(body.body, LIMITS.topicBody);
    if (!title.ok || !text.ok) {
      return sendJson(res, 400, {
        error: "Check fields",
        fields: { ...(title.ok ? {} : { title: title.error }), ...(text.ok ? {} : { body: text.error }) },
      });
    }
    const id = newId("t");
    stmt.topicAdd.run(id, me.id, title.value, text.value);
    return sendJson(res, 201, { id });
  }

  if (path === "/api/followed" && method === "GET") {
    return sendJson(res, 200, { topics: stmt.topicsFollowed.all(me.id).map(topicRow) });
  }

  const m = path.match(/^\/api\/topics\/([^/]+)(\/replies|\/follow)?$/);
  if (m) {
    let id;
    try {
      id = decodeURIComponent(m[1]);
    } catch {
      return sendJson(res, 404, { error: "Topic not found" });
    }
    const sub = m[2];
    const exists = !!stmt.topicGet.get(id);
    if (!exists) return sendJson(res, 404, { error: "Topic not found" });

    if (!sub && method === "GET") return sendJson(res, 200, topicDetail(id, me));

    if (sub === "/replies" && method === "POST") {
      const body = await readJson(req);
      const text = validateBody(body.body, LIMITS.replyBody);
      if (!text.ok) return sendJson(res, 400, { error: "Check fields", fields: { body: text.error } });
      stmt.replyAdd.run(newId("r"), id, me.id, text.value);
      return sendJson(res, 201, topicDetail(id, me));
    }

    if (sub === "/follow" && method === "POST") {
      const body = await readJson(req);
      if (typeof body.follow !== "boolean") return sendJson(res, 400, { error: "follow must be boolean" });
      if (body.follow) stmt.followAdd.run(me.id, id);
      else stmt.followDel.run(me.id, id);
      return sendJson(res, 200, topicDetail(id, me));
    }
  }

  return sendJson(res, 404, { error: "Not found" });
}

// ---------- static files ----------
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json; charset=utf-8",
  ".woff2": "font/woff2",
};

let indexHtml = null;
async function getIndex() {
  if (!indexHtml) indexHtml = await readFile(resolve(DIST, "index.html"));
  return indexHtml;
}

async function handleStatic(req, res, url) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, baseHeaders({ Allow: "GET, HEAD", "Content-Type": "text/plain" }));
    return res.end("Method not allowed");
  }
  let pathname;
  try {
    pathname = decodeURIComponent(url.pathname);
  } catch {
    pathname = "/";
  }
  if (pathname.startsWith("/assets/") || extname(pathname) !== "") {
    const file = resolve(DIST, "." + pathname);
    if (file.startsWith(DIST + sep)) {
      try {
        const st = await stat(file);
        if (st.isFile()) {
          const data = await readFile(file);
          res.writeHead(200, baseHeaders({
            "Content-Type": MIME[extname(file)] || "application/octet-stream",
            "Cache-Control": pathname.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache",
          }));
          return res.end(req.method === "HEAD" ? undefined : data);
        }
      } catch {
        /* fall through */
      }
    }
    if (pathname.startsWith("/assets/")) {
      res.writeHead(404, baseHeaders({ "Content-Type": "text/plain; charset=utf-8" }));
      return res.end("Not found");
    }
  }
  // SPA routes (client router renders Page not found for unknown paths).
  const html = await getIndex();
  res.writeHead(200, baseHeaders({ "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache" }));
  res.end(req.method === "HEAD" ? undefined : html);
}

const server = createServer(async (req, res) => {
  let url;
  try {
    url = new URL(req.url, "http://localhost");
  } catch {
    res.writeHead(400, baseHeaders());
    return res.end();
  }
  try {
    if (url.pathname === "/api" || url.pathname.startsWith("/api/")) await handleApi(req, res, url);
    else await handleStatic(req, res, url);
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error(e);
    if (!res.headersSent) sendJson(res, status, { error: status === 500 ? "Server error" : e.message });
    else res.end();
  }
});

if (isServerRunning()) {
  console.error("Another server instance is already running (see data/server.pid). Run `npm run stop` first.");
  process.exit(1);
}

try {
  await stat(resolve(DIST, "index.html"));
} catch {
  console.error("dist/index.html not found. Run `npm run build` first.");
  process.exit(1);
}

server.listen(PORT, HOST, () => {
  writePid();
  console.log(`Board listening on http://${HOST === "127.0.0.1" ? "localhost" : HOST}:${PORT} (pid ${process.pid})`);
});

function shutdown() {
  server.close(() => {
    try {
      db.close();
    } catch {
      /* ignore */
    }
    removePid();
    process.exit(0);
  });
  server.closeAllConnections?.();
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
