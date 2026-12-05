import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { openDb, transaction, ROOT, PID_PATH } from "./db.js";
import { verifyPassword } from "./passwords.js";

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "127.0.0.1";
const DIST = path.join(ROOT, "dist");
const STATUSES = ["open", "in-progress", "resolved"];

const db = openDb();

// ---------- validation ----------
const cpLength = (s) => [...s].length;
const normalizeNewlines = (s) => s.replace(/\r\n?/g, "\n");

function validateSubject(raw) {
  if (typeof raw !== "string") return { error: "Subject is required" };
  // Mirror the browser's single-line input behavior, then trim ASCII spaces/tabs.
  const value = raw.replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
  const n = cpLength(value);
  if (n === 0) return { error: "Subject is required" };
  if (n > 80) return { error: "Subject must be at most 80 characters" };
  return { value };
}

function validateBody(raw, max, label) {
  if (typeof raw !== "string") return { error: `${label} is required` };
  const value = normalizeNewlines(raw);
  if (/^[ \t\n]*$/.test(value)) return { error: `${label} is required` };
  if (cpLength(value) > max) return { error: `${label} must be at most ${max} characters` };
  return { value };
}

// ---------- helpers ----------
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
    let size = 0;
    const chunks = [];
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
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        resolve(parsed && typeof parsed === "object" ? parsed : {});
      } catch {
        reject(Object.assign(new Error("bad json"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function currentUser(req) {
  const token = parseCookies(req).sid;
  if (!token) return null;
  return (
    db
      .prepare(
        "SELECT a.id, a.account, a.display_name AS displayName, a.role FROM sessions s JOIN accounts a ON a.id = s.account_id WHERE s.token = ?",
      )
      .get(token) || null
  );
}

const TICKET_SELECT = `
  SELECT t.id, t.seq, t.subject, t.description, t.priority, t.status,
         t.requester_id AS requesterId, r.account AS requester,
         t.assignee_id AS assigneeId, a.account AS assignee,
         (SELECT COUNT(*) FROM messages m WHERE m.ticket_id = t.id) AS messageCount
  FROM tickets t
  JOIN accounts r ON r.id = t.requester_id
  LEFT JOIN accounts a ON a.id = t.assignee_id`;

function canRead(user, t) {
  return user.role === "staff" || t.requesterId === user.id;
}

function actionsFor(user, t) {
  const isOwner = user.role === "requester" && t.requesterId === user.id;
  const isStaff = user.role === "staff";
  return {
    claim: isStaff && t.status === "open" && t.assigneeId === null,
    resolve: isStaff && t.status === "in-progress" && t.assigneeId === user.id,
    reopen: isOwner && t.status === "resolved",
    message: (isOwner || isStaff) && (t.status === "open" || t.status === "in-progress"),
  };
}

function loadTicket(id) {
  return db.prepare(`${TICKET_SELECT} WHERE t.id = ?`).get(id) || null;
}

function shapeTicket(t) {
  return {
    id: t.id,
    subject: t.subject,
    description: t.description,
    priority: t.priority,
    status: t.status,
    requesterId: t.requesterId,
    requester: t.requester,
    assigneeId: t.assigneeId,
    assignee: t.assignee || "unassigned",
    messageCount: Number(t.messageCount),
  };
}

function ticketDetail(user, t) {
  const messages = db
    .prepare(
      "SELECT m.id, m.body, m.author_id AS authorId, a.account AS author FROM messages m JOIN accounts a ON a.id = m.author_id WHERE m.ticket_id = ? ORDER BY m.seq ASC, m.id ASC",
    )
    .all(t.id)
    .map((m) => ({ ...m }));
  return { ticket: shapeTicket(t), messages, actions: actionsFor(user, t) };
}

const newId = (prefix) => `${prefix}-${crypto.randomBytes(6).toString("hex")}`;

// ---------- API ----------
async function handleApi(req, res, url) {
  const method = req.method;
  const p = url.pathname;

  if (p === "/api/login" && method === "POST") {
    const body = await readJson(req);
    const row = db.prepare("SELECT id, password_hash FROM accounts WHERE account = ?").get(String(body.account ?? ""));
    if (!row || !verifyPassword(String(body.password ?? ""), row.password_hash)) {
      return send(res, 401, { error: "Invalid sign-in" });
    }
    const token = crypto.randomBytes(32).toString("hex");
    db.prepare("INSERT INTO sessions (token, account_id) VALUES (?, ?)").run(token, row.id);
    const user = db.prepare("SELECT id, account, display_name AS displayName, role FROM accounts WHERE id = ?").get(row.id);
    return send(res, 200, { user: { ...user } }, {
      "Set-Cookie": `sid=${token}; Path=/; HttpOnly; SameSite=Lax`,
    });
  }

  if (p === "/api/logout" && method === "POST") {
    const token = parseCookies(req).sid;
    if (token) db.prepare("DELETE FROM sessions WHERE token = ?").run(token);
    return send(res, 200, { ok: true }, { "Set-Cookie": "sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" });
  }

  const user = currentUser(req);

  if (p === "/api/me" && method === "GET") {
    return send(res, 200, { user: user ? { ...user } : null });
  }

  if (!user) return send(res, 401, { error: "Not signed in" });

  if (p === "/api/tickets" && method === "GET") {
    const status = url.searchParams.get("status");
    const where = [];
    const params = [];
    if (user.role !== "staff") {
      where.push("t.requester_id = ?");
      params.push(user.id);
    }
    if (STATUSES.includes(status)) {
      where.push("t.status = ?");
      params.push(status);
    }
    const sql = `${TICKET_SELECT} ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY t.seq DESC, t.id ASC`;
    const tickets = db.prepare(sql).all(...params).map(shapeTicket);
    return send(res, 200, { tickets });
  }

  if (p === "/api/tickets" && method === "POST") {
    if (user.role !== "requester") return send(res, 403, { error: "Action unavailable" });
    const body = await readJson(req);
    const subject = validateSubject(body.subject);
    const description = validateBody(body.description, 2000, "Description");
    const priority = body.priority === undefined || body.priority === "" ? "normal" : body.priority;
    const fieldErrors = {};
    if (subject.error) fieldErrors.subject = subject.error;
    if (description.error) fieldErrors.description = description.error;
    if (priority !== "normal" && priority !== "urgent") fieldErrors.priority = "Priority must be Normal or Urgent";
    if (Object.keys(fieldErrors).length) return send(res, 400, { error: "Check fields", fieldErrors });
    const id = newId("t");
    transaction(db, () => {
      const { next } = db.prepare("SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM tickets").get();
      db.prepare(
        "INSERT INTO tickets (seq, id, requester_id, subject, description, priority, status, assignee_id) VALUES (?, ?, ?, ?, ?, ?, 'open', NULL)",
      ).run(next, id, user.id, subject.value, description.value, priority);
    });
    return send(res, 201, ticketDetail(user, loadTicket(id)));
  }

  const m = p.match(/^\/api\/tickets\/([^/]+)(?:\/(claim|resolve|reopen|messages))?$/);
  if (m) {
    const id = decodeURIComponent(m[1]);
    const action = m[2];
    const t = loadTicket(id);
    if (!t || !canRead(user, t)) return send(res, 404, { error: "Ticket unavailable" });

    if (!action && method === "GET") return send(res, 200, ticketDetail(user, t));
    if (!action || method !== "POST") return send(res, 405, { error: "Method not allowed" });

    if (action === "messages") {
      const body = await readJson(req);
      const v = validateBody(body.body, 1000, "Message");
      const allowed = actionsFor(user, t).message;
      if (!allowed) return send(res, 409, { error: "Action unavailable" });
      if (v.error) return send(res, 400, { error: "Check fields", fieldErrors: { body: v.error } });
      const ok = transaction(db, () => {
        const cur = db.prepare("SELECT status FROM tickets WHERE id = ?").get(id);
        if (!cur || cur.status === "resolved") return false;
        const { next } = db.prepare("SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM messages").get();
        db.prepare("INSERT INTO messages (seq, id, ticket_id, author_id, body) VALUES (?, ?, ?, ?, ?)").run(
          next, newId("m"), id, user.id, v.value,
        );
        return true;
      });
      if (!ok) return send(res, 409, { error: "Action unavailable" });
      return send(res, 201, ticketDetail(user, loadTicket(id)));
    }

    await readJson(req).catch(() => ({}));
    if (!actionsFor(user, t)[action]) return send(res, 409, { error: "Action unavailable" });
    let result;
    if (action === "claim") {
      result = db
        .prepare("UPDATE tickets SET status = 'in-progress', assignee_id = ? WHERE id = ? AND status = 'open' AND assignee_id IS NULL")
        .run(user.id, id);
    } else if (action === "resolve") {
      result = db
        .prepare("UPDATE tickets SET status = 'resolved' WHERE id = ? AND status = 'in-progress' AND assignee_id = ?")
        .run(id, user.id);
    } else {
      result = db
        .prepare("UPDATE tickets SET status = 'open', assignee_id = NULL WHERE id = ? AND status = 'resolved' AND requester_id = ?")
        .run(id, user.id);
    }
    if (Number(result.changes) !== 1) return send(res, 409, { error: "Action unavailable" });
    return send(res, 200, ticketDetail(user, loadTicket(id)));
  }

  return send(res, 404, { error: "Not found" });
}

// ---------- static ----------
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json",
};

function serveStatic(req, res, url) {
  let rel;
  try {
    rel = decodeURIComponent(url.pathname);
  } catch {
    rel = "/";
  }
  const file = path.normalize(path.join(DIST, rel));
  if (file.startsWith(DIST + path.sep) && fs.existsSync(file) && fs.statSync(file).isFile()) {
    res.writeHead(200, {
      "Content-Type": MIME[path.extname(file)] || "application/octet-stream",
      "Cache-Control": rel.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache",
    });
    return fs.createReadStream(file).pipe(res);
  }
  const index = path.join(DIST, "index.html");
  if (!fs.existsSync(index)) {
    res.writeHead(500, { "Content-Type": "text/plain" });
    return res.end("Client build missing: run `npm run build` first.");
  }
  res.writeHead(200, { "Content-Type": MIME[".html"], "Cache-Control": "no-cache" });
  fs.createReadStream(index).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (url.pathname.startsWith("/api/")) return await handleApi(req, res, url);
    if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { error: "Method not allowed" });
    serveStatic(req, res, url);
  } catch (err) {
    if (!res.headersSent) send(res, err.status || 500, { error: err.status ? "Bad request" : "Server error" });
    if (!err.status) console.error(err);
  }
});

server.listen(PORT, HOST, () => {
  fs.writeFileSync(PID_PATH, String(process.pid));
  console.log(`Support desk listening on http://${HOST}:${PORT}`);
});

function shutdown() {
  server.close();
  try {
    if (fs.readFileSync(PID_PATH, "utf8").trim() === String(process.pid)) fs.unlinkSync(PID_PATH);
  } catch {}
  try {
    db.close();
  } catch {}
  process.exit(0);
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
