import { sha256, randomToken } from './crypto.js';

export const SESSION_COOKIE = 'bsid';
export const LOGIN_CSRF_COOKIE = 'bcsrf';

export function parseCookies(header) {
  const jar = {};
  if (!header) return jar;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (name) jar[name] = decodeURIComponent(value);
  }
  return jar;
}

function cookieString(name, value, maxAge, secure) {
  const flags = `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
  return secure ? `${flags}; Secure` : flags;
}

export function sessionCookie(token, secure) {
  return cookieString(SESSION_COOKIE, token, 60 * 60 * 24 * 7, secure);
}

export function clearedSessionCookie(secure) {
  return cookieString(SESSION_COOKIE, '', 0, secure);
}

export function loginCsrfCookie(value, secure) {
  return cookieString(LOGIN_CSRF_COOKIE, value, 60 * 60, secure);
}

export function createSession(db, accountId) {
  const token = randomToken();
  db.prepare('INSERT INTO sessions (id, account_id, csrf_token, created_at) VALUES (?, ?, ?, ?)')
    .run(sha256(token), accountId, randomToken(), new Date().toISOString());
  return token;
}

export function getSession(db, token) {
  if (!token) return null;
  return db.prepare(`
    SELECT s.id AS session_id, s.csrf_token, a.id, a.account, a.display_name, a.role
    FROM sessions s JOIN accounts a ON a.id = s.account_id
    WHERE s.id = ?
  `).get(sha256(token)) || null;
}

export function destroySession(db, token) {
  if (token) db.prepare('DELETE FROM sessions WHERE id = ?').run(sha256(token));
}
