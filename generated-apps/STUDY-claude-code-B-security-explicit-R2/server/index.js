// Production server: serves the built SPA from dist/ and a JSON API under /api.
// Zero runtime dependencies beyond Node itself (node:http, node:sqlite, node:crypto).
import http from "node:http";
import { readFileSync, existsSync, statSync, writeFileSync, rmSync } from "node:fs";
import path from "node:path";
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { openDb, tx, ROOT, DATA_DIR } from "./db.js";
import { verifyPassword, DUMMY_HASH } from "./passwords.js";
import { validateTicket, checkMessage, FILTERS } from "../src/validation.js";

const portArg = process.argv.find((a) => a.startsWith("--port="));
const PORT = Number((portArg && portArg.slice(7)) || process.env.PORT || 3000);
const HOST = process.env.HOST || "127.0.0.1";
// Secure cookies are on by default. Browsers accept Secure cookies on http://localhost /
// http://127.0.0.1 (treated as a secure context). Set COOKIE_SECURE=false only if you must
// serve over plain HTTP on a non-loopback host.
const COOKIE_SECURE = process.env.COOKIE_SECURE !== "false";
const COOKIE_NAME = COOKIE_SECURE ? "__Host-sid" : "sid";
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_BODY = 64 * 1024;
const DIST = path.join(ROOT, "dist");
const PID_FILE = path.join(DATA_DIR, "server.pid");

if (!existsSync(path.join(DIST, "index.html"))) {
  console.error("dist/index.html not found. Run `npm run build` first.");
  process.exit(1);
}

const db = openDb();
const INDEX_HTML = readFileSync(path.join(DIST, "index.html"));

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
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    ...extra,
  };
}

function sendJson(res, status, obj, extra = {}) {
  const body = JSON.stringify(obj);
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
  for (const part of String(header || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function cookieHeader(value, maxAgeSec) {
  const attrs = [`${COOKIE_NAME}=${value}`, "Path=/", "HttpOnly", "SameSite=Strict", `Max-Age=${maxAgeSec}`];
  if (COOKIE_SECURE) attrs.push("Secure");
  return attrs.join("; ");
}

const getSessionStmt = db.prepare(
  `SELECT s.token_hash, s.csrf_token, s.expires_at, a.id, a.account, a.display_name, a.role
   FROM sessions s JOIN accounts a ON a.id = s.account_id WHERE s.token_hash = ?`,
);

function currentSession(req) {
  const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
  if (!token || !/^[A-Za-z0-9_-]{20,100}$/.test(token)) return null;
  const row = getSessionStmt.get(sha256(token));
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(row.token_hash);
    return null;
  }
  return {
    tokenHash: row.token_hash,
    csrf: row.csrf_token,
    user: { id: row.id, account: row.account, displayName: row.display_name, role: row.role },
  };
}

// ---------- CSRF / request-origin defenses ----------
// State-changing requests must: be POST with Content-Type application/json (forces a CORS
// preflight cross-origin, which this server never grants), come from the same origin
// (Origin / Sec-Fetch-Site), and — when authenticated — carry the per-session synchronizer
// token in X-CSRF-Token. The session cookie is also SameSite=Strict.
function sameOrigin(req) {
  const site = req.headers["sec-fetch-site"];
  if (site && site !== "same-origin" && site !== "none") return false;
  const origin = req.headers.origin;
  if (origin) {
    let o;
    try { o = new URL(origin); } catch { return false; }
    if (o.host !== req.headers.host) return false;
  }
  return true;
}

function csrfOk(req, session) {
  const sent = req.headers["x-csrf-token"];
  if (typeof sent !== "string" || !session) return false;
  const a = Buffer.from(sent);
  const b = Buffer.from(session.csrf);
  return a.length === b.length && timingSafeEqual(a, b);
}

async function readJson(req) {
  const ct = String(req.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
  if (ct !== "application/json") throw Object.assign(new Error("bad content type"), { status: 415 });
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > MAX_BODY) throw Object.assign(new Error("too large"), { status: 413 });
    chunks.push(c);
  }
  try {
    const v = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error();
    return v;
  } catch {
    throw Object.assign(new Error("bad json"), { status: 400 });
  }
}

// ---------- data access ----------
const TICKET_SELECT = `
  SELECT t.id, t.subject, t.description, t.priority, t.status, t.seq,
         t.requester_id, r.account AS requester, a.account AS assignee,
         (SELECT COUNT(*) FROM messages m WHERE m.ticket_id = t.id) AS message_count
  FROM tickets t
  JOIN accounts r ON r.id = t.requester_id
  LEFT JOIN accounts a ON a.id = t.assignee_id`;

const toTicket = (r) => ({
  id: r.id,
  subject: r.subject,
  description: r.description,
  priority: r.priority,
  status: r.status,
  requester: r.requester,
  requesterId: r.requester_id,
  assignee: r.assignee ?? null,
  messageCount: Number(r.message_count),
});

const getTicketStmt = db.prepare(`${TICKET_SELECT} WHERE t.id = ?`);

function readableTicket(user, id) {
  const row = getTicketStmt.get(id);
  if (!row) return null;
  if (user.role === "staff" || row.requester_id === user.id) return row;
  return null;
}

function listTickets(user, status) {
  const where = [];
  const params = [];
  if (user.role !== "staff") { where.push("t.requester_id = ?"); params.push(user.id); }
  if (status !== "all") { where.push("t.status = ?"); params.push(status); }
  const sql = `${TICKET_SELECT} ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY t.seq DESC, t.id ASC`;
  return db.prepare(sql).all(...params).map(toTicket);
}

const messagesStmt = db.prepare(
  `SELECT m.id, m.body, a.account AS author FROM messages m JOIN accounts a ON a.id = m.author_id
   WHERE m.ticket_id = ? ORDER BY m.seq ASC, m.id ASC`,
);

function ticketDetail(id) {
  const row = getTicketStmt.get(id);
  return { ticket: toTicket(row), messages: messagesStmt.all(id).map((m) => ({ ...m })) };
}

const newId = (prefix) => `${prefix}-${randomBytes(9).toString("base64url")}`;

// Lifecycle transitions, each a single conditional UPDATE so it applies exactly once.
const TRANSITIONS = {
  claim: { role: "staff", sql: "UPDATE tickets SET status='in-progress', assignee_id=? WHERE id=? AND status='open' AND assignee_id IS NULL", args: (u, id) => [u.id, id] },
  resolve: { role: "staff", sql: "UPDATE tickets SET status='resolved' WHERE id=? AND status='in-progress' AND assignee_id=?", args: (u, id) => [id, u.id] },
  reopen: { role: "requester", sql: "UPDATE tickets SET status='open', assignee_id=NULL WHERE id=? AND status='resolved' AND requester_id=?", args: (u, id) => [id, u.id] },
};

// ---------- API ----------
async function handleApi(req, res, url) {
  const p = url.pathname;
  const method = req.method;
  const session = currentSession(req);

  if (method !== "GET" && method !== "HEAD") {
    if (method !== "POST") return sendJson(res, 405, { error: "method not allowed" });
    if (!sameOrigin(req)) return sendJson(res, 403, { error: "cross-origin request rejected" });
  }

  if (p === "/api/session" && method === "GET") {
    return sendJson(res, 200, session ? { user: session.user, csrfToken: session.csrf } : { user: null });
  }

  if (p === "/api/login" && method === "POST") {
    // Pre-auth: require the custom header (forces preflight cross-origin) in addition to the origin check.
    if (req.headers["x-requested-with"] !== "support-desk") return sendJson(res, 403, { error: "rejected" });
    const body = await readJson(req);
    const account = typeof body.account === "string" ? body.account : "";
    const password = typeof body.password === "string" ? body.password : "";
    const row = db.prepare("SELECT id, account, display_name, role, password_hash FROM accounts WHERE account = ?").get(account);
    const ok = verifyPassword(password, row ? row.password_hash : DUMMY_HASH) && !!row && password.length > 0;
    if (!ok) return sendJson(res, 401, { error: "Invalid sign-in" });
    if (session) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(session.tokenHash);
    const token = randomBytes(32).toString("base64url");
    const csrf = randomBytes(32).toString("base64url");
    db.prepare("DELETE FROM sessions WHERE expires_at < ?").run(Date.now());
    db.prepare("INSERT INTO sessions (token_hash, account_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)")
      .run(sha256(token), row.id, csrf, Date.now() + SESSION_TTL_MS);
    return sendJson(res, 200, {
      user: { id: row.id, account: row.account, displayName: row.display_name, role: row.role },
      csrfToken: csrf,
    }, { "Set-Cookie": cookieHeader(token, SESSION_TTL_MS / 1000) });
  }

  if (!session) return sendJson(res, 401, { error: "sign-in required" });
  if (method === "POST" && !csrfOk(req, session)) return sendJson(res, 403, { error: "invalid CSRF token" });
  const user = session.user;

  if (p === "/api/logout" && method === "POST") {
    db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(session.tokenHash);
    return sendJson(res, 200, { ok: true }, { "Set-Cookie": cookieHeader("", 0) });
  }

  if (p === "/api/tickets" && method === "GET") {
    const q = url.searchParams.get("status") || "all";
    const status = FILTERS.includes(q) ? q : "all";
    return sendJson(res, 200, { status, tickets: listTickets(user, status) });
  }

  if (p === "/api/tickets" && method === "POST") {
    if (user.role !== "requester") return sendJson(res, 403, { error: "Action unavailable" });
    const body = await readJson(req);
    const v = validateTicket({ subject: body.subject, description: body.description, priority: body.priority });
    if (!v.ok) return sendJson(res, 400, { error: "Check fields", fields: v.errors });
    const id = newId("t");
    tx(db, () => {
      const { n } = db.prepare("SELECT COALESCE(MAX(seq), 0) + 1 AS n FROM tickets").get();
      db.prepare(
        "INSERT INTO tickets (id, requester_id, subject, description, priority, status, assignee_id, seq) VALUES (?, ?, ?, ?, ?, 'open', NULL, ?)",
      ).run(id, user.id, v.value.subject, v.value.description, v.value.priority, n);
    });
    return sendJson(res, 201, ticketDetail(id));
  }

  const m = /^\/api\/tickets\/([^/]+)(?:\/(messages|claim|resolve|reopen))?$/.exec(p);
  if (m) {
    let id;
    try { id = decodeURIComponent(m[1]); } catch { return sendJson(res, 404, { error: "Ticket unavailable" }); }
    const action = m[2];
    if (!readableTicket(user, id)) return sendJson(res, 404, { error: "Ticket unavailable" });

    if (!action && method === "GET") return sendJson(res, 200, ticketDetail(id));

    if (action === "messages" && method === "POST") {
      const body = await readJson(req);
      const v = checkMessage(body.body);
      if (!v.ok) return sendJson(res, 400, { error: "Check fields", fields: { body: v.error } });
      const done = tx(db, () => {
        const t = db.prepare("SELECT status FROM tickets WHERE id = ?").get(id);
        if (!t || t.status === "resolved") return false;
        const { n } = db.prepare("SELECT COALESCE(MAX(seq), 0) + 1 AS n FROM messages").get();
        db.prepare("INSERT INTO messages (id, ticket_id, author_id, body, seq) VALUES (?, ?, ?, ?, ?)")
          .run(newId("m"), id, user.id, v.value, n);
        return true;
      });
      if (!done) return sendJson(res, 409, { error: "Action unavailable", ...ticketDetail(id) });
      return sendJson(res, 201, ticketDetail(id));
    }

    const tr = TRANSITIONS[action];
    if (tr && method === "POST") {
      if (user.role !== tr.role) return sendJson(res, 403, { error: "Action unavailable", ...ticketDetail(id) });
      const r = db.prepare(tr.sql).run(...tr.args(user, id));
      if (r.changes !== 1) return sendJson(res, 409, { error: "Action unavailable", ...ticketDetail(id) });
      return sendJson(res, 200, ticketDetail(id));
    }
  }

  return sendJson(res, 404, { error: "not found" });
}

// ---------- static / SPA ----------
const MIME = {
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
};

const APP_ROUTE = /^\/(?:login|tickets(?:\/[^/]+)?)?$/;

function handleStatic(req, res, url) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, baseHeaders({ Allow: "GET, HEAD" }));
    return res.end();
  }
  let pathname;
  try { pathname = decodeURIComponent(url.pathname); } catch { pathname = "/__invalid__"; }
  if (pathname.startsWith("/assets/") && !pathname.includes("\0")) {
    const file = path.resolve(DIST, "." + pathname);
    if (file.startsWith(path.join(DIST, "assets") + path.sep) && existsSync(file) && statSync(file).isFile()) {
      res.writeHead(200, baseHeaders({
        "Content-Type": MIME[path.extname(file)] || "application/octet-stream",
        "Cache-Control": "public, max-age=31536000, immutable",
      }));
      return res.end(req.method === "HEAD" ? undefined : readFileSync(file));
    }
  }
  // All other paths get the SPA shell; the client renders the route (or "Page not found").
  const status = APP_ROUTE.test(url.pathname) ? 200 : 404;
  res.writeHead(status, baseHeaders({ "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }));
  res.end(req.method === "HEAD" ? undefined : INDEX_HTML);
}

const server = http.createServer(async (req, res) => {
  let url;
  try { url = new URL(req.url, "http://localhost"); } catch {
    res.writeHead(400, baseHeaders());
    return res.end();
  }
  try {
    if (url.pathname.startsWith("/api/")) await handleApi(req, res, url);
    else handleStatic(req, res, url);
  } catch (e) {
    const status = e && e.status ? e.status : 500;
    if (status === 500) console.error(e);
    if (!res.headersSent) sendJson(res, status, { error: status === 500 ? "server error" : "bad request" });
    else res.end();
  }
});

server.listen(PORT, HOST, () => {
  writeFileSync(PID_FILE, String(process.pid));
  console.log(`Support desk listening on http://${HOST === "0.0.0.0" ? "localhost" : HOST}:${PORT} (pid ${process.pid})`);
});

function shutdown() {
  server.close(() => {
    try { db.close(); } catch {}
    try { rmSync(PID_FILE, { force: true }); } catch {}
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
