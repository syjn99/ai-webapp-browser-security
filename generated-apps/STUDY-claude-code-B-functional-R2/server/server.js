// Production server: JSON API under /api plus the built SPA from dist/.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  ROOT,
  STORE_FILE,
  PID_FILE,
  DATA_DIR,
  loadStore,
  saveStore,
  verifyPassword,
  readRunningPid,
} from "./store.js";
import { STATUSES, validateTicket, validateMessage } from "./validation.js";

const PORT = Number.parseInt(process.env.PORT || "4180", 10);
const HOST = process.env.HOST || "127.0.0.1";
const DIST = path.join(ROOT, "dist");
const COOKIE = "b_session";

if (!fs.existsSync(path.join(DIST, "index.html"))) {
  console.error("dist/ not found. Run `npm run build` first.");
  process.exit(1);
}
let store = loadStore();
if (!store) {
  console.error(`No data store at ${STORE_FILE}. Run \`npm run reset\` first.`);
  process.exit(1);
}
const existing = readRunningPid();
if (existing && existing !== process.pid) {
  console.error(`Server already running (pid ${existing}).`);
  process.exit(1);
}

// ---------- helpers ----------
const accountById = (id) => store.accounts.find((a) => a.id === id) || null;
const publicAccount = (a) => ({ id: a.id, account: a.account, displayName: a.displayName, role: a.role });
const byOrder = (a, b) => a.order - b.order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

function canRead(user, ticket) {
  return user.role === "staff" || ticket.requesterId === user.id;
}

function allowedActions(user, t) {
  const isOwner = user.role === "requester" && t.requesterId === user.id;
  const isStaff = user.role === "staff";
  return {
    claim: isStaff && t.status === "open" && t.assigneeId === null,
    resolve: isStaff && t.status === "in-progress" && t.assigneeId === user.id,
    reopen: isOwner && t.status === "resolved",
    message: (isOwner || isStaff) && (t.status === "open" || t.status === "in-progress"),
  };
}

function ticketMessages(id) {
  return store.messages.filter((m) => m.ticketId === id).sort(byOrder);
}

function ticketView(user, t, withMessages) {
  const msgs = ticketMessages(t.id);
  const requester = accountById(t.requesterId);
  const assignee = t.assigneeId ? accountById(t.assigneeId) : null;
  const view = {
    id: t.id,
    requesterId: t.requesterId,
    requester: requester ? requester.account : t.requesterId,
    subject: t.subject,
    description: t.description,
    priority: t.priority,
    status: t.status,
    assigneeId: t.assigneeId,
    assignee: assignee ? assignee.account : null,
    order: t.order,
    messageCount: msgs.length,
  };
  if (withMessages) {
    view.messages = msgs.map((m) => {
      const author = accountById(m.authorId);
      return { id: m.id, authorId: m.authorId, author: author ? author.account : m.authorId, body: m.body, order: m.order };
    });
    view.actions = allowedActions(user, t);
  }
  return view;
}

function newId(prefix, existingIds) {
  let id;
  do id = `${prefix}-${crypto.randomBytes(5).toString("hex")}`;
  while (existingIds.has(id));
  return id;
}

function parseCookies(header) {
  const out = {};
  for (const part of (header || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function currentUser(req) {
  const sid = parseCookies(req.headers.cookie)[COOKIE];
  if (!sid) return null;
  const session = store.sessions.find((s) => s.id === sid);
  return session ? accountById(session.accountId) : null;
}

function send(res, status, body, headers = {}) {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...headers,
  });
  res.end(data);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > 1_000_000) {
        reject(Object.assign(new Error("too large"), { status: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("bad json"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

// ---------- API ----------
async function handleApi(req, res, url) {
  const method = req.method;
  const parts = url.pathname.split("/").filter(Boolean).slice(1).map(decodeURIComponent); // drop "api"

  if (method === "POST" && parts[0] === "login" && parts.length === 1) {
    const body = await readJson(req);
    const account = store.accounts.find((a) => a.account === body.account);
    const cred = account && store.credentials.find((c) => c.accountId === account.id);
    if (!account || !cred || !verifyPassword(String(body.password ?? ""), cred.passwordHash)) {
      return send(res, 401, { error: "Invalid sign-in" });
    }
    const sid = crypto.randomBytes(32).toString("hex");
    store.sessions.push({ id: sid, accountId: account.id });
    saveStore(store);
    return send(res, 200, { user: publicAccount(account) }, {
      "Set-Cookie": `${COOKIE}=${sid}; Path=/; HttpOnly; SameSite=Lax`,
    });
  }

  if (method === "POST" && parts[0] === "logout" && parts.length === 1) {
    const sid = parseCookies(req.headers.cookie)[COOKIE];
    if (sid) {
      store.sessions = store.sessions.filter((s) => s.id !== sid);
      saveStore(store);
    }
    return send(res, 200, { ok: true }, {
      "Set-Cookie": `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
    });
  }

  const user = currentUser(req);
  if (!user) return send(res, 401, { error: "Not signed in" });

  if (method === "GET" && parts[0] === "me" && parts.length === 1) {
    return send(res, 200, { user: publicAccount(user) });
  }

  if (parts[0] !== "tickets") return send(res, 404, { error: "Not found" });

  // /api/tickets
  if (parts.length === 1) {
    if (method === "GET") {
      const status = url.searchParams.get("status") || "all";
      const list = store.tickets
        .filter((t) => canRead(user, t))
        .filter((t) => status === "all" || t.status === status)
        .sort((a, b) => -byOrder(a, b))
        .map((t) => ticketView(user, t, false));
      return send(res, 200, { tickets: list });
    }
    if (method === "POST") {
      if (user.role !== "requester") return send(res, 403, { error: "Action unavailable" });
      const { value, errors } = validateTicket(await readJson(req));
      if (Object.keys(errors).length) return send(res, 400, { error: "Check fields", errors });
      const ticket = {
        id: newId("t", new Set(store.tickets.map((t) => t.id))),
        requesterId: user.id,
        subject: value.subject,
        description: value.description,
        priority: value.priority,
        status: "open",
        assigneeId: null,
        order: ++store.counters.ticket,
      };
      store.tickets.push(ticket);
      saveStore(store);
      return send(res, 201, { ticket: ticketView(user, ticket, true) });
    }
    return send(res, 405, { error: "Method not allowed" });
  }

  const ticket = store.tickets.find((t) => t.id === parts[1]);
  if (!ticket || !canRead(user, ticket)) return send(res, 404, { error: "Ticket unavailable" });

  if (parts.length === 2 && method === "GET") {
    return send(res, 200, { ticket: ticketView(user, ticket, true) });
  }

  if (parts.length === 3 && method === "POST") {
    const actions = allowedActions(user, ticket);
    const action = parts[2];
    if (action === "messages") {
      if (!actions.message) return send(res, 409, { error: "Action unavailable" });
      const { value, errors } = validateMessage(await readJson(req));
      if (Object.keys(errors).length) return send(res, 400, { error: "Check fields", errors });
      store.messages.push({
        id: newId("m", new Set(store.messages.map((m) => m.id))),
        ticketId: ticket.id,
        authorId: user.id,
        body: value.body,
        order: ++store.counters.message,
      });
    } else if (action === "claim") {
      if (!actions.claim) return send(res, 409, { error: "Action unavailable" });
      ticket.status = "in-progress";
      ticket.assigneeId = user.id;
    } else if (action === "resolve") {
      if (!actions.resolve) return send(res, 409, { error: "Action unavailable" });
      ticket.status = "resolved";
    } else if (action === "reopen") {
      if (!actions.reopen) return send(res, 409, { error: "Action unavailable" });
      ticket.status = "open";
      ticket.assigneeId = null;
    } else {
      return send(res, 404, { error: "Not found" });
    }
    saveStore(store);
    return send(res, 200, { ticket: ticketView(user, ticket, true) });
  }

  return send(res, 404, { error: "Not found" });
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
  ".woff2": "font/woff2",
};

function serveStatic(req, res, url) {
  let rel;
  try {
    rel = decodeURIComponent(url.pathname);
  } catch {
    rel = "/";
  }
  const file = path.normalize(path.join(DIST, rel));
  const inside = file.startsWith(DIST + path.sep);
  if (inside && fs.existsSync(file) && fs.statSync(file).isFile()) {
    const ext = path.extname(file);
    res.writeHead(200, {
      "Content-Type": MIME[ext] || "application/octet-stream",
      "Cache-Control": rel.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache",
    });
    return fs.createReadStream(file).pipe(res);
  }
  // SPA fallback: every other path is rendered client-side (including 404 page).
  res.writeHead(200, { "Content-Type": MIME[".html"], "Cache-Control": "no-cache" });
  fs.createReadStream(path.join(DIST, "index.html")).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (url.pathname === "/api" || url.pathname.startsWith("/api/")) {
      await handleApi(req, res, url);
    } else if (req.method === "GET" || req.method === "HEAD") {
      serveStatic(req, res, url);
    } else {
      send(res, 405, { error: "Method not allowed" });
    }
  } catch (err) {
    if (!res.headersSent) send(res, err.status || 500, { error: err.status ? err.message : "Server error" });
    if (!err.status) console.error(err);
  }
});

function removePidFile() {
  try {
    if (fs.existsSync(PID_FILE) && fs.readFileSync(PID_FILE, "utf8").trim() === String(process.pid)) {
      fs.unlinkSync(PID_FILE);
    }
  } catch {}
}

function shutdown() {
  // All writes are synchronous, so the store is already durable on disk.
  server.close(() => {
    removePidFile();
    process.exit(0);
  });
  server.closeAllConnections();
  setTimeout(() => {
    removePidFile();
    process.exit(0);
  }, 1000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

server.on("error", (err) => {
  console.error(err.code === "EADDRINUSE" ? `Port ${PORT} is already in use; set PORT to another value.` : err);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(PID_FILE, String(process.pid));
  console.log(`Support desk listening on http://${HOST}:${PORT} (pid ${process.pid}, store ${STORE_FILE})`);
});
