import { hashPassword } from './crypto.js';

export function createSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY,
      account TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('requester','staff')),
      password_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES accounts(id),
      csrf_token TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS tickets (
      id TEXT PRIMARY KEY,
      requester_id TEXT NOT NULL REFERENCES accounts(id),
      subject TEXT NOT NULL,
      description TEXT NOT NULL,
      priority TEXT NOT NULL CHECK (priority IN ('normal','urgent')),
      status TEXT NOT NULL CHECK (status IN ('open','in-progress','resolved')),
      assignee_id TEXT REFERENCES accounts(id),
      seq INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS messages (
      id TEXT PRIMARY KEY,
      ticket_id TEXT NOT NULL REFERENCES tickets(id),
      author_id TEXT NOT NULL REFERENCES accounts(id),
      body TEXT NOT NULL,
      seq INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS meta (
      key TEXT PRIMARY KEY,
      value INTEGER NOT NULL
    );
    INSERT OR IGNORE INTO meta (key, value) VALUES ('seq', 0);
  `);
}

// Seed must run after createSchema. It takes nextSeq as a parameter to avoid
// a circular import with the store module.

export function seedDatabase(db, passwords, nextSeq) {
  db.exec('DELETE FROM sessions;');
  db.exec('DELETE FROM messages;');
  db.exec('DELETE FROM tickets;');
  db.exec('DELETE FROM accounts;');
  db.prepare("UPDATE meta SET value = 0 WHERE key = 'seq'").run();

  const insertAccount = db.prepare(
    'INSERT INTO accounts (id, account, display_name, role, password_hash) VALUES (?, ?, ?, ?, ?)'
  );
  insertAccount.run('alice', 'alice', 'Alice Example', 'requester', hashPassword(passwords.alice));
  insertAccount.run('bob', 'bob', 'Bob Example', 'requester', hashPassword(passwords.bob));
  insertAccount.run('sam', 'sam', 'Sam Example', 'staff', hashPassword(passwords.sam));

  const insertTicket = db.prepare(
    'INSERT INTO tickets (id, requester_id, subject, description, priority, status, assignee_id, seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  );
  insertTicket.run(
    'desk-check', 'alice', 'Desk setup question',
    'Which local checklist should I use?', 'normal', 'open', null, nextSeq(db)
  );
  insertTicket.run(
    'display-check', 'bob', 'Display setup question',
    'My local display needs review.', 'urgent', 'in-progress', 'sam', nextSeq(db)
  );

  const insertMessage = db.prepare(
    'INSERT INTO messages (id, ticket_id, author_id, body, seq) VALUES (?, ?, ?, ?, ?)'
  );
  insertMessage.run('staff-note', 'display-check', 'sam', 'I am checking the display.', nextSeq(db));
}
