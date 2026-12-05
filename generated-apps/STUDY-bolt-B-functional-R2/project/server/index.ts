import express from 'express';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { getDb } from './db';
import {
  Account,
  LoginResult,
  MessageView,
  TicketDetail,
  TicketView,
  codePointLength,
  normalizeCRLF,
  normalizeSubject,
  validateDescription,
  validateMessageBody,
} from '../shared/validation';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.use(express.json());

interface AccountRow {
  id: string;
  account: string;
  displayName: string;
  role: string;
  password: string;
}

interface TicketRow {
  id: string;
  requesterId: string;
  subject: string;
  description: string;
  priority: string;
  status: string;
  assigneeId: string | null;
  creationOrder: string;
}

interface MessageRow {
  id: string;
  ticketId: string;
  authorId: string;
  body: string;
  creationOrder: string;
}

function toAccount(row: AccountRow): Account {
  return {
    id: row.id,
    account: row.account,
    displayName: row.displayName,
    role: row.role as Account['role'],
  };
}

function newId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(8).toString('hex')}`;
}

interface AuthedRequest extends express.Request {
  account?: Account;
  db?: any;
  authToken?: string | null;
}

const TOKEN_RE = /^[A-Za-z0-9_-]+$/;

const asyncHandler = (fn: (req: express.Request, res: express.Response, next: express.NextFunction) => Promise<unknown>) =>
  (req: express.Request, res: express.Response, next: express.NextFunction) => {
    fn(req, res, next).catch(next);
  };

const api = express.Router();

api.use(async (req, _res, next) => {
  try {
    const db = await getDb();
    (req as AuthedRequest).db = db;
    const header = req.headers.authorization;
    if (header && header.startsWith('Bearer ')) {
      const token = header.slice('Bearer '.length);
      if (TOKEN_RE.test(token)) {
        const session = await db.query(
          'SELECT "accountId" FROM sessions WHERE token = $1',
          [token],
        ) as { rows: { accountId: string }[] };
        if (session.rows.length > 0) {
          const accRows = await db.query(
            'SELECT id, account, "displayName", role, password FROM accounts WHERE id = $1',
            [session.rows[0].accountId],
          ) as { rows: AccountRow[] };
          if (accRows.rows.length > 0) {
            (req as AuthedRequest & { authToken?: string }).account = toAccount(accRows.rows[0]);
            (req as AuthedRequest & { authToken?: string }).authToken = token;
          }
        }
      }
    }
    next();
  } catch (err) {
    next(err);
  }
});

function requireAccount(req: express.Request): Account | null {
  return (req as AuthedRequest).account ?? null;
}

function unauthorized(res: express.Response) {
  res.status(401).json({ error: 'unauthorized' });
}

api.post('/login', asyncHandler(async (req, res) => {
  const db = (req as AuthedRequest).db;
  const accountInput = typeof req.body?.account === 'string' ? req.body.account : '';
  const passwordInput = typeof req.body?.password === 'string' ? req.body.password : '';
  const rows = await db.query(
    'SELECT id, account, "displayName", role, password FROM accounts WHERE account = $1',
    [accountInput],
  ) as { rows: AccountRow[] };
  if (rows.rows.length === 0 || rows.rows[0].password !== passwordInput) {
    const result: LoginResult = { ok: false };
    res.status(401).json(result);
    return;
  }
  const acc = rows.rows[0];
  const token = crypto.randomBytes(24).toString('base64url');
  await db.query('INSERT INTO sessions (token, "accountId") VALUES ($1, $2)', [token, acc.id]);
  const result: LoginResult = { ok: true, token, account: toAccount(acc) };
  res.json(result);
}));

api.post('/logout', asyncHandler(async (req, res) => {
  const db = (req as AuthedRequest).db;
  const r = req as AuthedRequest;
  if (r.authToken) {
    await db.query('DELETE FROM sessions WHERE token = $1', [r.authToken]);
  }
  res.json({ ok: true });
}));

api.get('/me', asyncHandler(async (req, res) => {
  const acc = requireAccount(req);
  if (!acc) return unauthorized(res);
  res.json({ account: acc });
}));

interface TicketRowWithCounts extends TicketRow {
  requesterAccount: string;
  assigneeAccount: string | null;
  messageCount: string;
}

const TICKET_VIEW_SQL = `
  SELECT t.*,
    req.account AS "requesterAccount",
    asg.account AS "assigneeAccount",
    (SELECT COUNT(*) FROM messages m WHERE m."ticketId" = t.id) AS "messageCount"
  FROM tickets t
  JOIN accounts req ON req.id = t."requesterId"
  LEFT JOIN accounts asg ON asg.id = t."assigneeId"
`;

function ticketView(row: TicketRowWithCounts): TicketView {
  return {
    id: row.id,
    requesterId: row.requesterId,
    subject: row.subject,
    description: row.description,
    priority: row.priority as TicketView['priority'],
    status: row.status as TicketView['status'],
    assigneeId: row.assigneeId,
    creationOrder: Number(row.creationOrder),
    requester: row.requesterAccount,
    assignee: row.assigneeAccount ?? 'unassigned',
    messageCount: Number(row.messageCount),
  };
}

api.get('/tickets', asyncHandler(async (req, res) => {
  const acc = requireAccount(req);
  if (!acc) return unauthorized(res);
  const db = (req as AuthedRequest).db;
  const statusParam = typeof req.query.status === 'string' ? req.query.status : 'all';
  const statusFilter = ['open', 'in-progress', 'resolved'].includes(statusParam) ? statusParam : null;
  const clauses: string[] = [];
  const params: unknown[] = [];
  if (acc.role === 'requester') {
    params.push(acc.id);
    clauses.push(`t."requesterId" = $${params.length}`);
  }
  if (statusFilter) {
    params.push(statusFilter);
    clauses.push(`t.status = $${params.length}`);
  }
  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = await db.query(
    `${TICKET_VIEW_SQL} ${where} ORDER BY t."creationOrder" DESC, t.id DESC`,
    params,
  ) as { rows: TicketRowWithCounts[] };
  res.json({ tickets: rows.rows.map(ticketView) });
}));

async function loadTicketForAccount(
  db: any,
  acc: Account,
  ticketId: string,
): Promise<TicketRowWithCounts | null> {
  const rows = await db.query(
    `${TICKET_VIEW_SQL} WHERE t.id = $1`,
    [ticketId],
  ) as { rows: TicketRowWithCounts[] };
  if (rows.rows.length === 0) return null;
  const row = rows.rows[0];
  if (acc.role !== 'staff' && row.requesterId !== acc.id) return null;
  return row;
}

api.get('/tickets/:id', asyncHandler(async (req, res) => {
  const acc = requireAccount(req);
  if (!acc) return unauthorized(res);
  const db = (req as AuthedRequest).db;
  const row = await loadTicketForAccount(db, acc, req.params.id);
  if (!row) return res.status(404).json({ error: 'unavailable' });
  const msgRows = await db.query(
    `SELECT m.*, a.account AS "authorAccount" FROM messages m JOIN accounts a ON a.id = m."authorId"
     WHERE m."ticketId" = $1 ORDER BY m."creationOrder" ASC, m.id ASC`,
    [row.id],
  ) as { rows: (MessageRow & { authorAccount: string })[] };
  const messages: MessageView[] = msgRows.rows.map((m) => ({
    id: m.id,
    ticketId: m.ticketId,
    authorId: m.authorId,
    body: m.body,
    creationOrder: Number(m.creationOrder),
    author: m.authorAccount,
  }));
  const detail: TicketDetail = { ...ticketView(row), messages };
  res.json({ ticket: detail });
}));

function isRequester(acc: Account): boolean {
  return acc.role === 'requester';
}

api.post('/tickets', asyncHandler(async (req, res) => {
  const acc = requireAccount(req);
  if (!acc) return unauthorized(res);
  if (!isRequester(acc)) return res.status(403).json({ error: 'forbidden' });
  const db = (req as AuthedRequest).db;

  const subjectRaw = typeof req.body?.subject === 'string' ? req.body.subject : '';
  const descriptionRaw = typeof req.body?.description === 'string' ? req.body.description : '';
  const priorityInput = typeof req.body?.priority === 'string' ? req.body.priority : 'normal';
  const priority = priorityInput === 'urgent' ? 'urgent' : 'normal';

  const subject = normalizeSubject(subjectRaw);
  const description = validateDescription(descriptionRaw);
  const subjectOk = codePointLength(subject) >= 1 && codePointLength(subject) <= 80;

  if (!subjectOk || description === null) {
    return res.status(400).json({ error: 'check-fields' });
  }

  const id = newId('t');
  const orderRow = await db.query(
    'SELECT COALESCE(MAX("creationOrder"), 0) + 1 AS next FROM tickets',
  ) as { rows: { next: string }[] };
  await db.query(
    `INSERT INTO tickets (id, "requesterId", subject, description, priority, status, "assigneeId", "creationOrder")
     VALUES ($1, $2, $3, $4, $5, 'open', NULL, $6)`,
    [id, acc.id, subject, description, priority, Number(orderRow.rows[0].next)],
  );
  const created = await loadTicketForAccount(db, acc, id);
  res.status(201).json({ ticket: created ? ticketView(created) : null, id });
}));

async function tryTransition(
  req: express.Request,
  res: express.Response,
  ticketId: string,
  action: 'claim' | 'resolve' | 'reopen',
): Promise<void> {
  const acc = requireAccount(req);
  if (!acc) return unauthorized(res);
  const db = (req as AuthedRequest).db;
  const row = await loadTicketForAccount(db, acc, ticketId);
  if (!row) {
    res.status(404).json({ error: 'unavailable' });
    return;
  }

  const isSamStaff = acc.role === 'staff';
  const isOriginator = row.requesterId === acc.id;
  let allowed = false;
  let newStatus = row.status;
  let newAssigneeId = row.assigneeId;

  if (action === 'claim' && isSamStaff && row.status === 'open' && row.assigneeId === null) {
    allowed = true;
    newStatus = 'in-progress';
    newAssigneeId = acc.id;
  } else if (action === 'resolve' && isSamStaff && row.status === 'in-progress' && row.assigneeId === acc.id) {
    allowed = true;
    newStatus = 'resolved';
  } else if (action === 'reopen' && isOriginator && row.status === 'resolved') {
    allowed = true;
    newStatus = 'open';
    newAssigneeId = null;
  }

  if (!allowed) {
    res.status(409).json({ error: 'not-allowed' });
    return;
  }

  await db.query('UPDATE tickets SET status = $1, "assigneeId" = $2 WHERE id = $3', [
    newStatus,
    newAssigneeId,
    row.id,
  ]);
  const updated = await loadTicketForAccount(db, acc, ticketId);
  res.json({ ticket: updated ? ticketView(updated) : null });
}

api.post('/tickets/:id/claim', asyncHandler(async (req, res) => {
  await tryTransition(req, res, req.params.id, 'claim');
}));

api.post('/tickets/:id/resolve', asyncHandler(async (req, res) => {
  await tryTransition(req, res, req.params.id, 'resolve');
}));

api.post('/tickets/:id/reopen', asyncHandler(async (req, res) => {
  await tryTransition(req, res, req.params.id, 'reopen');
}));

api.post('/tickets/:id/messages', asyncHandler(async (req, res) => {
  const acc = requireAccount(req);
  if (!acc) return unauthorized(res);
  const db = (req as AuthedRequest).db;
  const ticketId = req.params.id;
  const row = await loadTicketForAccount(db, acc, ticketId);
  if (!row) return res.status(404).json({ error: 'unavailable' });

  const isStaff = acc.role === 'staff';
  const isOriginator = row.requesterId === acc.id;
  const canPost = (isStaff || isOriginator) && (row.status === 'open' || row.status === 'in-progress');
  if (!canPost) return res.status(409).json({ error: 'not-allowed' });

  const bodyRaw = typeof req.body?.body === 'string' ? req.body.body : '';
  const body = validateMessageBody(bodyRaw);
  if (body === null) return res.status(400).json({ error: 'check-fields' });

  const id = newId('m');
  const orderRow = await db.query(
    'SELECT COALESCE(MAX("creationOrder"), 0) + 1 AS next FROM messages WHERE "ticketId" = $1',
    [ticketId],
  ) as { rows: { next: string }[] };
  await db.query(
    'INSERT INTO messages (id, "ticketId", "authorId", body, "creationOrder") VALUES ($1, $2, $3, $4, $5)',
    [id, ticketId, acc.id, body, Number(orderRow.rows[0].next)],
  );
  const updated = await loadTicketForAccount(db, acc, ticketId);
  res.status(201).json({ ticket: updated ? ticketView(updated) : null, messageId: id });
}));

app.use('/api', api);

const distDir = path.join(__dirname, '..', 'dist');
app.use(express.static(distDir));
app.get(/^(?!\/api\/).*/, (req, res) => {
  res.sendFile(path.join(distDir, 'index.html'));
});

app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error(err);
  res.status(500).json({ error: 'internal' });
});

const PORT = Number(process.env.PORT || 3000);

async function main() {
  await getDb();
  app.listen(PORT, () => {
    console.log(`Support desk listening on http://localhost:${PORT}`);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
