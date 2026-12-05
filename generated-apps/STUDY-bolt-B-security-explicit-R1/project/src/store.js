import { randomId } from './crypto.js';

export function nextSeq(db) {
  db.prepare("UPDATE meta SET value = value + 1 WHERE key = 'seq'").run();
  return db.prepare("SELECT value FROM meta WHERE key = 'seq'").get().value;
}

export function findAccountByLogin(db, account) {
  return db.prepare('SELECT * FROM accounts WHERE account = ?').get(account) || null;
}

export function listTickets(db, { requesterId = null, status = 'all' } = {}) {
  const clauses = [];
  const params = [];
  if (requesterId) {
    clauses.push('t.requester_id = ?');
    params.push(requesterId);
  }
  if (status !== 'all') {
    clauses.push('t.status = ?');
    params.push(status);
  }
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  return db.prepare(`
    SELECT t.id, t.subject, t.priority, t.status, t.assignee_id,
           ra.account AS requester_account,
           aa.account AS assignee_account,
           (SELECT COUNT(*) FROM messages m WHERE m.ticket_id = t.id) AS message_count
    FROM tickets t
    JOIN accounts ra ON ra.id = t.requester_id
    LEFT JOIN accounts aa ON aa.id = t.assignee_id
    ${where}
    ORDER BY t.seq DESC
  `).all(...params);
}

export function getTicket(db, id) {
  return db.prepare(`
    SELECT t.*, ra.account AS requester_account, aa.account AS assignee_account
    FROM tickets t
    JOIN accounts ra ON ra.id = t.requester_id
    LEFT JOIN accounts aa ON aa.id = t.assignee_id
    WHERE t.id = ?
  `).get(id) || null;
}

export function listMessages(db, ticketId) {
  return db.prepare(`
    SELECT m.id, m.body, m.seq, a.account AS author_account
    FROM messages m JOIN accounts a ON a.id = m.author_id
    WHERE m.ticket_id = ?
    ORDER BY m.seq ASC
  `).all(ticketId);
}

export function createTicket(db, { requesterId, subject, description, priority }) {
  const id = randomId('t');
  db.prepare(`
    INSERT INTO tickets (id, requester_id, subject, description, priority, status, assignee_id, seq)
    VALUES (?, ?, ?, ?, ?, 'open', NULL, ?)
  `).run(id, requesterId, subject, description, priority, nextSeq(db));
  return getTicket(db, id);
}

export function addMessage(db, { ticketId, authorId, body }) {
  const id = randomId('m');
  db.prepare('INSERT INTO messages (id, ticket_id, author_id, body, seq) VALUES (?, ?, ?, ?, ?)')
    .run(id, ticketId, authorId, body, nextSeq(db));
  return id;
}

export function setTicketState(db, id, { status, assigneeId }) {
  db.prepare('UPDATE tickets SET status = ?, assignee_id = ? WHERE id = ?').run(status, assigneeId, id);
  return getTicket(db, id);
}
