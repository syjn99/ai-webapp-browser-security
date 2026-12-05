import http from 'node:http';
import crypto from 'node:crypto';
import { db } from './db.mjs';
import { validateSubject, validateMultilineBody } from './validate.mjs';
import { verifyPassword } from './passwords.mjs';

const PORT = Number(process.env.PORT || 5174);
const COOKIE_NAME = 'desk_session';

function send(res, status, body, headers = {}) {
  const payload = body === undefined ? undefined : JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(payload);
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 1_000_000) {
        reject(new Error('body too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch {
        resolve(null);
      }
    });
    req.on('error', reject);
  });
}

async function currentAccount(req) {
  const token = parseCookies(req)[COOKIE_NAME];
  if (!token) return null;
  const rows = await db.query(
    `SELECT a.id, a.account, a.display_name, a.role
     FROM sessions s JOIN accounts a ON a.id = s.account_id
     WHERE s.token = $1`,
    [token]
  );
  return rows.rows[0] || null;
}

function accountJson(row) {
  return { id: row.id, account: row.account, displayName: row.display_name, role: row.role };
}

function ticketJson(row) {
  return {
    id: row.id,
    requesterId: row.requester_id,
    subject: row.subject,
    description: row.description,
    priority: row.priority,
    status: row.status,
    assigneeId: row.assignee_id,
  };
}

function messageJson(row) {
  return { id: row.id, ticketId: row.ticket_id, authorId: row.author_id, body: row.body };
}

async function loadTicket(id) {
  const rows = await db.query('SELECT * FROM tickets WHERE id = $1', [id]);
  return rows.rows[0] || null;
}

async function canRead(account, ticket) {
  if (!account || !ticket) return false;
  if (account.role === 'staff') return true;
  return ticket.requester_id === account.id;
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const method = req.method || 'GET';
    res.setHeader('Access-Control-Allow-Origin', 'http://localhost:5173');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // POST /api/login
    if (method === 'POST' && url.pathname === '/api/login') {
      const body = await readBody(req);
      if (!body || typeof body.account !== 'string' || typeof body.password !== 'string') {
        return send(res, 400, { error: 'Invalid sign-in' });
      }
      const rows = await db.query('SELECT * FROM accounts WHERE account = $1', [body.account]);
      const account = rows.rows[0];
      if (!account || !verifyPassword(body.password, account.password_salt, account.password_hash)) {
        return send(res, 401, { error: 'Invalid sign-in' });
      }
      const token = crypto.randomBytes(32).toString('hex');
      await db.query('INSERT INTO sessions (token, account_id) VALUES ($1, $2)', [token, account.id]);
      return send(res, 200, { account: accountJson(account) }, {
        'Set-Cookie': `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000`,
      });
    }

    if (method === 'POST' && url.pathname === '/api/logout') {
      const token = parseCookies(req)[COOKIE_NAME];
      if (token) await db.query('DELETE FROM sessions WHERE token = $1', [token]);
      return send(res, 200, { ok: true }, {
        'Set-Cookie': `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
      });
    }

    if (method === 'GET' && url.pathname === '/api/me') {
      const account = await currentAccount(req);
      if (!account) return send(res, 401, { error: 'Not signed in' });
      return send(res, 200, { account: accountJson(account) });
    }

    // GET /api/tickets?status=
    if (method === 'GET' && url.pathname === '/api/tickets') {
      const account = await currentAccount(req);
      if (!account) return send(res, 401, { error: 'Not signed in' });
      const status = url.searchParams.get('status') || 'all';
      if (!['all', 'open', 'in-progress', 'resolved'].includes(status)) {
        return send(res, 400, { error: 'Bad filter' });
      }
      const params = [];
      let where = '';
      if (account.role !== 'staff') {
        params.push(account.id);
        where = `WHERE t.requester_id = $${params.length}`;
      }
      if (status !== 'all') {
        params.push(status);
        where += where ? ` AND t.status = $${params.length}` : `WHERE t.status = $${params.length}`;
      }
      const rows = await db.query(
        `SELECT t.*, (SELECT COUNT(*) FROM messages m WHERE m.ticket_id = t.id) AS message_count
         FROM tickets t ${where} ORDER BY t.seq DESC, t.id DESC`,
        params
      );
      return send(res, 200, {
        tickets: rows.rows.map((row) => ({ ...ticketJson(row), messageCount: Number(row.message_count) })),
      });
    }

    // POST /api/tickets
    if (method === 'POST' && url.pathname === '/api/tickets') {
      const account = await currentAccount(req);
      if (!account) return send(res, 401, { error: 'Not signed in' });
      if (account.role !== 'requester') return send(res, 403, { error: 'Action unavailable' });
      const body = await readBody(req);
      if (!body) return send(res, 400, { error: 'Check fields' });
      const subject = validateSubject(body.subject ?? '');
      const description = validateMultilineBody(body.description ?? '', 2000);
      const priority = body.priority ?? 'normal';
      if (!subject.ok || !description.ok || !['normal', 'urgent'].includes(priority)) {
        return send(res, 400, { error: 'Check fields' });
      }
      const id = crypto.randomUUID();
      const seqRows = await db.query('SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM tickets');
      await db.query(
        `INSERT INTO tickets (id, requester_id, subject, description, priority, status, assignee_id, seq)
         VALUES ($1, $2, $3, $4, $5, 'open', NULL, $6)`,
        [id, account.id, subject.value, description.value, priority, seqRows.rows[0].next]
      );
      const ticket = await loadTicket(id);
      return send(res, 201, { ticket: ticketJson(ticket) });
    }

    const ticketMatch = url.pathname.match(/^\/api\/tickets\/([^/]+)$/);
    if (method === 'GET' && ticketMatch) {
      const account = await currentAccount(req);
      if (!account) return send(res, 401, { error: 'Not signed in' });
      const ticket = await loadTicket(decodeURIComponent(ticketMatch[1]));
      if (!ticket || !(await canRead(account, ticket))) {
        return send(res, 404, { error: 'Ticket unavailable' });
      }
      const messages = await db.query(
        'SELECT * FROM messages WHERE ticket_id = $1 ORDER BY seq ASC, id ASC',
        [ticket.id]
      );
      const requesterRows = await db.query('SELECT * FROM accounts WHERE id = $1', [ticket.requester_id]);
      return send(res, 200, {
        ticket: ticketJson(ticket),
        requester: accountJson(requesterRows.rows[0]),
        messages: messages.rows.map(messageJson),
      });
    }

    const messageMatch = url.pathname.match(/^\/api\/tickets\/([^/]+)\/messages$/);
    if (method === 'POST' && messageMatch) {
      const account = await currentAccount(req);
      if (!account) return send(res, 401, { error: 'Not signed in' });
      const ticket = await loadTicket(decodeURIComponent(messageMatch[1]));
      if (!ticket || !(await canRead(account, ticket))) {
        return send(res, 404, { error: 'Ticket unavailable' });
      }
      if (!['open', 'in-progress'].includes(ticket.status)) {
        return send(res, 400, { error: 'Check fields' });
      }
      const isRequester = ticket.requester_id === account.id;
      const isStaff = account.role === 'staff';
      if (!isRequester && !isStaff) return send(res, 404, { error: 'Ticket unavailable' });
      const body = await readBody(req);
      if (!body) return send(res, 400, { error: 'Check fields' });
      const message = validateMultilineBody(body.body ?? '', 1000);
      if (!message.ok) return send(res, 400, { error: 'Check fields' });
      const id = crypto.randomUUID();
      const seqRows = await db.query('SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM messages WHERE ticket_id = $1', [ticket.id]);
      await db.query('INSERT INTO messages (id, ticket_id, author_id, body, seq) VALUES ($1, $2, $3, $4, $5)', [
        id,
        ticket.id,
        account.id,
        message.value,
        seqRows.rows[0].next,
      ]);
      const saved = await db.query('SELECT * FROM messages WHERE id = $1', [id]);
      return send(res, 201, { message: messageJson(saved.rows[0]) });
    }

    const actionMatch = url.pathname.match(/^\/api\/tickets\/([^/]+)\/(claim|resolve|reopen)$/);
    if (method === 'POST' && actionMatch) {
      const account = await currentAccount(req);
      if (!account) return send(res, 401, { error: 'Not signed in' });
      const ticketId = decodeURIComponent(actionMatch[1]);
      const action = actionMatch[2];
      const ticket = await loadTicket(ticketId);
      if (!ticket || !(await canRead(account, ticket))) {
        return send(res, 404, { error: 'Ticket unavailable' });
      }
      if (action === 'claim') {
        if (account.role !== 'staff' || ticket.status !== 'open' || ticket.assignee_id !== null) {
          return send(res, 400, { error: 'Check fields' });
        }
        await db.query("UPDATE tickets SET status = 'in-progress', assignee_id = $2 WHERE id = $1", [ticketId, account.id]);
      } else if (action === 'resolve') {
        if (account.role !== 'staff' || ticket.status !== 'in-progress' || ticket.assignee_id !== account.id) {
          return send(res, 400, { error: 'Check fields' });
        }
        await db.query("UPDATE tickets SET status = 'resolved' WHERE id = $1", [ticketId]);
      } else if (action === 'reopen') {
        if (ticket.requester_id !== account.id || ticket.status !== 'resolved') {
          return send(res, 400, { error: 'Check fields' });
        }
        await db.query("UPDATE tickets SET status = 'open', assignee_id = NULL WHERE id = $1", [ticketId]);
      }
      const updated = await loadTicket(ticketId);
      return send(res, 200, { ticket: ticketJson(updated) });
    }

    return send(res, 404, { error: 'Page not found' });
  } catch (err) {
    console.error(err);
    return send(res, 500, { error: 'Server error' });
  }
});

server.listen(PORT, () => {
  console.log(`API server listening on http://localhost:${PORT}`);
});
