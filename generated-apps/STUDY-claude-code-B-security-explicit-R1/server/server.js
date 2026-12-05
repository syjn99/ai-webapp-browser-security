// Support desk production server: JSON API + static SPA, Node.js built-ins only.
import http from "node:http";
import https from "node:https";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, rmSync, statSync } from "node:fs";
import path from "node:path";
import { ROOT, PID_PATH, openDb } from "./db.js";
import { verifyPassword, DUMMY } from "./passwords.js";
import { validateTicket, validateMessage, FILTERS } from "../src/shared/validation.js";

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "127.0.0.1";
const DIST = path.join(ROOT, "dist");
const TLS_CERT = process.env.TLS_CERT;
const TLS_KEY = process.env.TLS_KEY;
// Secure cookies are on by default (browsers accept them on http://localhost).
// Set COOKIE_SECURE=false only for a non-localhost plain-HTTP setup.
const COOKIE_SECURE = !/^(0|false|no)$/i.test(process.env.COOKIE_SECURE || "true");
const COOKIE_NAME = COOKIE_SECURE ? "__Host-sid" : "sid";
const SESSION_MAX_AGE_S = 60 * 60 * 12;
const MAX_BODY_BYTES = 64 * 1024;

if (!existsSync(path.join(DIST, "index.html"))) {
  console.error("dist/index.html not found. Run `npm run build` first.");
  process.exit(1);
}

const db = openDb();
if (db.prepare("SELECT COUNT(*) AS n FROM accounts").get().n === 0) {
  console.warn("Warning: no accounts in the data store. Stop the server and run `npm run reset` with fixture passwords.");
}

// ---------- security headers ----------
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

function baseHeaders(extra = {}) {
  return {
    "Content-Security-Policy": CSP,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    ...(TLS_CERT ? { "Strict-Transport-Security": "max-age=31536000" } : {}),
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

function redirect(res, location) {
  res.writeHead(302, baseHeaders({ Location: location, "Cache-Control": "no-store" }));
  res.end();
}

// ---------- sessions ----------
const sha256 = (s) => createHash("sha256").update(s).digest("hex");

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function cookieHeader(value, maxAge) {
  return [
    `${COOKIE_NAME}=${value}`,
    "Path=/",
    `Max-Age=${maxAge}`,
    "HttpOnly",
    "SameSite=Strict",
    ...(COOKIE_SECURE ? ["Secure"] : []),
  ].join("; ");
}

const q = {
  sessionByHash: db.prepare(
    `SELECT s.token_hash, s.csrf_token, s.created_at, a.id, a.account, a.display_name, a.role
     FROM sessions s JOIN accounts a ON a.id = s.account_id WHERE s.token_hash = ?`,
  ),
  insertSession: db.prepare("INSERT INTO sessions (token_hash, account_id, csrf_token, created_at) VALUES (?, ?, ?, ?)"),
  deleteSession: db.prepare("DELETE FROM sessions WHERE token_hash = ?"),
  purgeSessions: db.prepare("DELETE FROM sessions WHERE created_at < ?"),
  accountByName: db.prepare("SELECT * FROM accounts WHERE account = ?"),
  ticketById: db.prepare(
    `SELECT t.*, r.account AS requester_account, s.account AS assignee_account,
       (SELECT COUNT(*) FROM messages m WHERE m.ticket_id = t.id) AS message_count
     FROM tickets t JOIN accounts r ON r.id = t.requester_id LEFT JOIN accounts s ON s.id = t.assignee_id
     WHERE t.id = ?`,
  ),
  listTickets: db.prepare(
    `SELECT t.*, r.account AS requester_account, s.account AS assignee_account,
       (SELECT COUNT(*) FROM messages m WHERE m.ticket_id = t.id) AS message_count
     FROM tickets t JOIN accounts r ON r.id = t.requester_id LEFT JOIN accounts s ON s.id = t.assignee_id
     WHERE (:all = 1 OR t.requester_id = :requester)
       AND (:status = 'all' OR t.status = :status)
     ORDER BY t.seq DESC, t.id ASC`,
  ),
  messages: db.prepare(
    `SELECT m.id, m.body, a.account AS author_account FROM messages m
     JOIN accounts a ON a.id = m.author_id WHERE m.ticket_id = ? ORDER BY m.seq ASC, m.id ASC`,
  ),
  insertTicket: db.prepare(
    `INSERT INTO tickets (id, requester_id, subject, description, priority, status, assignee_id)
     VALUES (?, ?, ?, ?, ?, 'open', NULL)`,
  ),
  insertMessage: db.prepare("INSERT INTO messages (id, ticket_id, author_id, body) VALUES (?, ?, ?, ?)"),
  claim: db.prepare("UPDATE tickets SET status = 'in-progress', assignee_id = ? WHERE id = ? AND status = 'open' AND assignee_id IS NULL"),
  resolve: db.prepare("UPDATE tickets SET status = 'resolved' WHERE id = ? AND status = 'in-progress' AND assignee_id = ?"),
  reopen: db.prepare("UPDATE tickets SET status = 'open', assignee_id = NULL WHERE id = ? AND status = 'resolved' AND requester_id = ?"),
};

function getSession(req) {
  const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
  if (!token || !/^[A-Za-z0-9_-]{20,100}$/.test(token)) return null;
  const row = q.sessionByHash.get(sha256(token));
  if (!row) return null;
  if (row.created_at < Date.now() - SESSION_MAX_AGE_S * 1000) {
    q.deleteSession.run(row.token_hash);
    return null;
  }
  return {
    tokenHash: row.token_hash,
    csrf: row.csrf_token,
    user: { id: row.id, account: row.account, displayName: row.display_name, role: row.role },
  };
}

// ---------- CSRF / origin checks ----------
function expectedOrigins(req) {
  const host = req.headers.host;
  if (!host) return [];
  return [`http://${host}`, `https://${host}`];
}

function sameOriginRequest(req) {
  const site = req.headers["sec-fetch-site"];
  if (site && site !== "same-origin" && site !== "none") return false;
  const origin = req.headers.origin;
  if (origin && !expectedOrigins(req).includes(origin)) return false;
  const ct = (req.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
  return ct === "application/json";
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("too large"), { status: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      if (size === 0) return resolve({});
      try {
        const v = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        resolve(v && typeof v === "object" && !Array.isArray(v) ? v : {});
      } catch {
        reject(Object.assign(new Error("bad json"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

// ---------- domain ----------
function canRead(user, t) {
  return user.role === "staff" || t.requester_id === user.id;
}

function allowedActions(user, t) {
  const isOwner = user.role === "requester" && t.requester_id === user.id;
  const isStaff = user.role === "staff";
  return {
    claim: isStaff && t.status === "open" && t.assignee_id === null,
    resolve: isStaff && t.status === "in-progress" && t.assignee_id === user.id,
    reopen: isOwner && t.status === "resolved",
    message: (isStaff || isOwner) && (t.status === "open" || t.status === "in-progress"),
  };
}

function ticketDto(t) {
  return {
    id: t.id,
    subject: t.subject,
    description: t.description,
    priority: t.priority,
    status: t.status,
    requester: t.requester_account,
    assignee: t.assignee_account ?? null,
    messageCount: Number(t.message_count),
  };
}

function detail(user, id) {
  const t = q.ticketById.get(id);
  if (!t || !canRead(user, t)) return null;
  return {
    ticket: ticketDto(t),
    messages: q.messages.all(id).map((m) => ({ id: m.id, author: m.author_account, body: m.body })),
    actions: allowedActions(user, t),
  };
}

const newId = () => randomUUID().replace(/-/g, "").slice(0, 16);

// ---------- API ----------
async function handleApi(req, res, url) {
  const method = req.method;
  const p = url.pathname;
  const session = getSession(req);

  if (method === "GET" && p === "/api/session") {
    if (!session) return sendJson(res, 200, { user: null });
    return sendJson(res, 200, { user: session.user, csrf: session.csrf });
  }

  if (method === "POST" && p === "/api/login") {
    if (!sameOriginRequest(req)) return sendJson(res, 403, { error: "Forbidden" });
    const body = await readJson(req);
    const account = typeof body.account === "string" ? body.account : "";
    const password = typeof body.password === "string" ? body.password : "";
    const row = account ? q.accountByName.get(account) : undefined;
    const ok = row
      ? verifyPassword(password, row.password_salt, row.password_hash)
      : (verifyPassword(password, DUMMY.salt, DUMMY.hash), false);
    if (!ok || password.length === 0) return sendJson(res, 401, { error: "Invalid sign-in" });
    if (session) q.deleteSession.run(session.tokenHash); // rotate session on login
    q.purgeSessions.run(Date.now() - SESSION_MAX_AGE_S * 1000);
    const token = randomBytes(32).toString("base64url");
    const csrf = randomBytes(32).toString("base64url");
    q.insertSession.run(sha256(token), row.id, csrf, Date.now());
    return sendJson(
      res, 200,
      { user: { id: row.id, account: row.account, displayName: row.display_name, role: row.role }, csrf },
      { "Set-Cookie": cookieHeader(token, SESSION_MAX_AGE_S) },
    );
  }

  if (!session) return sendJson(res, 401, { error: "Sign-in required" });
  const user = session.user;

  if (method !== "GET") {
    // CSRF defense for every authenticated state change: SameSite=Strict cookie,
    // same-origin Origin / Sec-Fetch-Site, JSON content type, and a per-session token.
    if (!sameOriginRequest(req) || !safeEqual(req.headers["x-csrf-token"], session.csrf)) {
      return sendJson(res, 403, { error: "Forbidden" });
    }
  }

  if (method === "POST" && p === "/api/logout") {
    q.deleteSession.run(session.tokenHash);
    return sendJson(res, 200, { ok: true }, { "Set-Cookie": cookieHeader("", 0) });
  }

  if (p === "/api/tickets") {
    if (method === "GET") {
      const raw = url.searchParams.get("status") || "all";
      const status = FILTERS.includes(raw) ? raw : "all";
      const rows = q.listTickets.all({ all: user.role === "staff" ? 1 : 0, requester: user.id, status });
      return sendJson(res, 200, { status, tickets: rows.map(ticketDto) });
    }
    if (method === "POST") {
      if (user.role !== "requester") return sendJson(res, 403, { error: "Action unavailable" });
      const body = await readJson(req);
      const v = validateTicket(body);
      if (!v.ok) return sendJson(res, 400, { error: "Check fields", fields: v.errors });
      const id = newId();
      q.insertTicket.run(id, user.id, v.value.subject, v.value.description, v.value.priority);
      return sendJson(res, 201, { id });
    }
    return sendJson(res, 405, { error: "Method not allowed" });
  }

  const m = /^\/api\/tickets\/([^/]+)(?:\/(claim|resolve|reopen|messages))?$/.exec(p);
  if (m) {
    let id;
    try {
      id = decodeURIComponent(m[1]);
    } catch {
      return sendJson(res, 404, { error: "Ticket unavailable" });
    }
    const action = m[2];
    const current = detail(user, id);
    if (!current) return sendJson(res, 404, { error: "Ticket unavailable" });
    if (!action) {
      if (method !== "GET") return sendJson(res, 405, { error: "Method not allowed" });
      return sendJson(res, 200, current);
    }
    if (method !== "POST") return sendJson(res, 405, { error: "Method not allowed" });
    let changed = 0;
    if (action === "messages") {
      const body = await readJson(req);
      if (!current.actions.message) return sendJson(res, 409, { error: "Action unavailable", ...current });
      const v = validateMessage(body);
      if (!v.ok) return sendJson(res, 400, { error: "Check fields", fields: v.errors });
      q.insertMessage.run(newId(), id, user.id, v.value.body);
      changed = 1;
    } else if (action === "claim" && current.actions.claim) {
      changed = Number(q.claim.run(user.id, id).changes);
    } else if (action === "resolve" && current.actions.resolve) {
      changed = Number(q.resolve.run(id, user.id).changes);
    } else if (action === "reopen" && current.actions.reopen) {
      changed = Number(q.reopen.run(id, user.id).changes);
    }
    const after = detail(user, id);
    if (!changed) return sendJson(res, 409, { error: "Action unavailable", ...after });
    return sendJson(res, 200, after);
  }

  return sendJson(res, 404, { error: "Not found" });
}

// ---------- static / SPA ----------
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
const INDEX_HTML = readFileSync(path.join(DIST, "index.html"));

function serveIndex(res, status = 200) {
  res.writeHead(status, baseHeaders({ "Content-Type": MIME[".html"], "Cache-Control": "no-store" }));
  res.end(INDEX_HTML);
}

function tryStatic(req, res, pathname) {
  if (pathname === "/" || pathname === "/index.html") return false;
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return false;
  }
  if (decoded.includes("\0")) return false;
  const file = path.resolve(DIST, "." + path.posix.normalize(decoded));
  if (!file.startsWith(DIST + path.sep)) return false; // path traversal guard
  let st;
  try {
    st = statSync(file);
  } catch {
    return false;
  }
  if (!st.isFile()) return false;
  const ext = path.extname(file).toLowerCase();
  const immutable = decoded.startsWith("/assets/");
  res.writeHead(200, baseHeaders({
    "Content-Type": MIME[ext] || "application/octet-stream",
    "Cache-Control": immutable ? "public, max-age=31536000, immutable" : "no-cache",
  }));
  res.end(req.method === "HEAD" ? undefined : readFileSync(file));
  return true;
}

function isAppRoute(p) {
  return p === "/tickets" || p === "/tickets/new" || /^\/tickets\/[^/]+$/.test(p);
}

function handlePage(req, res, url) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, baseHeaders({ Allow: "GET, HEAD" }));
    return res.end();
  }
  const p = url.pathname;
  if (tryStatic(req, res, p)) return;
  const session = getSession(req);
  if (p === "/") return redirect(res, session ? "/tickets" : "/login");
  if (p === "/login") return session ? redirect(res, "/tickets") : serveIndex(res);
  if (isAppRoute(p)) return session ? serveIndex(res) : redirect(res, "/login");
  return serveIndex(res, 404); // SPA renders "Page not found"
}

async function handler(req, res) {
  let url;
  try {
    url = new URL(req.url, "http://localhost");
  } catch {
    res.writeHead(400, baseHeaders());
    return res.end();
  }
  try {
    if (url.pathname.startsWith("/api/")) await handleApi(req, res, url);
    else handlePage(req, res, url);
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error(e);
    if (!res.headersSent) sendJson(res, status, { error: status === 500 ? "Server error" : "Bad request" });
    else res.end();
  }
}

const server = TLS_CERT && TLS_KEY
  ? https.createServer({ cert: readFileSync(TLS_CERT), key: readFileSync(TLS_KEY) }, handler)
  : http.createServer(handler);

server.listen(PORT, HOST, () => {
  writeFileSync(PID_PATH, String(process.pid));
  console.log(`Support desk listening on ${TLS_CERT ? "https" : "http"}://${HOST === "127.0.0.1" ? "localhost" : HOST}:${PORT} (pid ${process.pid})`);
});

let stopping = false;
function shutdown(sig) {
  if (stopping) return;
  stopping = true;
  console.log(`Received ${sig}, stopping.`);
  const finish = () => {
    try { db.close(); } catch {}
    rmSync(PID_PATH, { force: true });
    process.exit(0);
  };
  server.close(finish);
  server.closeAllConnections?.();
  setTimeout(finish, 3000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
