import http from 'node:http';
import { openDb } from './src/db.js';
import { createSchema, seedDatabase } from './src/schema.js';
import { findAccountByLogin, listTickets, getTicket, listMessages, createTicket, addMessage, setTicketState, nextSeq } from './src/store.js';
import { validateTicketForm, validateMessageForm } from './src/validate.js';
import { verifyPassword, randomToken } from './src/crypto.js';
import { SESSION_COOKIE, LOGIN_CSRF_COOKIE, parseCookies, sessionCookie, clearedSessionCookie, loginCsrfCookie, createSession, getSession, destroySession } from './src/session.js';
import { loginPage, ticketsPage, newTicketPage, ticketDetailPage, unavailablePage } from './src/views.js';

const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 3000);
const isSecureRequest = (req) => req.socket.encrypted === true || (req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';

function cspHeader() {
  if (process.env.CSP_REPORT_ONLY === '1') {
    return { 'Content-Security-Policy-Report-Only': process.env.CSP_REPORT_URI ? `default-src 'self'; report-uri ${process.env.CSP_REPORT_URI}` : "default-src 'self'" };
  }
  return { 'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'" };
}

function securityHeaders(isSecure) {
  return {
    ...cspHeader(),
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    ...(isSecure ? { 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains' } : {}),
  };
}

function sendHtml(res, req, html, { status = 200, cookies = [] } = {}) {
  res.writeHead(status, {
    ...securityHeaders(isSecureRequest(req)),
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    ...(cookies.length ? { 'Set-Cookie': cookies } : {}),
  });
  res.end(html);
}

function redirect(res, req, location, { cookies = [] } = {}) {
  res.writeHead(303, {
    ...securityHeaders(isSecureRequest(req)),
    Location: location,
    'Cache-Control': 'no-store',
    ...(cookies.length ? { 'Set-Cookie': cookies } : {}),
  });
  res.end();
}

const ALLOWED_URL_RE = /^\/(tickets(\?|$)|tickets\/new$|tickets\/[A-Za-z0-9-]+$|tickets\/[A-Za-z0-9-]+\/(messages|actions\/(claim|resolve|reopen))$|logout$)/;

function sanitizeTarget(target) {
  if (!target || !target.startsWith('/') || target.startsWith('//')) return '/tickets';
  if (!ALLOWED_URL_RE.test(target)) return '/tickets';
  return target;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 100_000) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function parseForm(raw) {
  const params = new URLSearchParams(raw);
  const form = {};
  for (const [key, value] of params) form[key] = value;
  return form;
}

async function handle(req, res, url, db) {
  const path = url.pathname;
  const method = req.method;
  const cookies = parseCookies(req.headers.cookie);
  const secure = isSecureRequest(req);
  const session = getSession(db, cookies[SESSION_COOKIE]);
  const user = session
    ? { id: session.id, account: session.account, displayName: session.display_name, role: session.role, csrfToken: session.csrf_token }
    : null;
  const localCookies = [];

  const requireSignedIn = () => {
    if (user) return true;
    redirect(res, req, '/login', { cookies: localCookies });
    return false;
  };
  const checkCsrf = async () => {
    const form = parseForm(await readBody(req));
    if (!user || !form._csrf || form._csrf !== user.csrfToken) {
      sendHtml(res, req, unavailablePage({ user: user || { account: '', role: '', displayName: '' }, kind: 'action' }), { status: 403, cookies: localCookies });
      return null;
    }
    return form;
  };

  if (method === 'GET' && path === '/') {
    if (user) redirect(res, req, '/tickets', { cookies: localCookies });
    else redirect(res, req, '/login', { cookies: localCookies });
    return;
  }

  if (path === '/login') {
    if (user) {
      redirect(res, req, '/tickets', { cookies: localCookies });
      return;
    }
    if (method === 'GET') {
      localCookies.push(loginCsrfCookie(randomToken(), secure));
      sendHtml(res, req, loginPage({ error: false, values: {}, csrf: '' }), { cookies: localCookies });
      return;
    }
    if (method === 'POST') {
      const form = parseForm(await readBody(req));
      const submitted = form._csrf || '';
      const expected = cookies[LOGIN_CSRF_COOKIE] || '';
      const account = typeof form.account === 'string' ? form.account : '';
      const password = typeof form.password === 'string' ? form.password : '';
      const rec = account ? findAccountByLogin(db, account) : null;
      const ok = rec && submitted === expected && verifyPassword(password, rec.password_hash);
      if (!ok) {
        localCookies.push(loginCsrfCookie(randomToken(), secure));
        sendHtml(res, req, loginPage({ error: true, values: { account }, csrf: '' }), { status: 401, cookies: localCookies });
        return;
      }
      const token = createSession(db, rec.id);
      localCookies.push(sessionCookie(token, secure));
      redirect(res, req, '/tickets', { cookies: localCookies });
      return;
    }
  }

  if (path === '/logout' && method === 'POST') {
    const form = parseForm(await readBody(req));
    if (user && form._csrf === user.csrfToken) {
      destroySession(db, cookies[SESSION_COOKIE]);
      localCookies.push(clearedSessionCookie(secure));
      redirect(res, req, '/login', { cookies: localCookies });
      return;
    }
    sendHtml(res, req, unavailablePage({ user: user || { account: '', role: '', displayName: '' }, kind: 'action' }), { status: 403, cookies: localCookies });
    return;
  }

  if (path === '/tickets' && method === 'GET') {
    if (!requireSignedIn()) return;
    const filter = ['all', 'open', 'in-progress', 'resolved'].includes(url.searchParams.get('status') || '')
      ? url.searchParams.get('status')
      : 'all';
    const tickets = listTickets(db, { requesterId: user.role === 'requester' ? user.id : null, status: filter });
    sendHtml(res, req, ticketsPage({ user, tickets, filter, csrf: user.csrfToken }), { cookies: localCookies });
    return;
  }

  if (path === '/tickets/new') {
    if (!requireSignedIn()) return;
    if (user.role !== 'requester') {
      sendHtml(res, req, unavailablePage({ user, kind: 'action' }), { status: 404, cookies: localCookies });
      return;
    }
    if (method === 'GET') {
      sendHtml(res, req, newTicketPage({ user, values: {}, errors: {}, formError: false, csrf: user.csrfToken }), { cookies: localCookies });
      return;
    }
    if (method === 'POST') {
      const form = await checkCsrf();
      if (!form) return;
      const result = validateTicketForm(form);
      if (!result.ok) {
        sendHtml(res, req, newTicketPage({ user, values: result.values, errors: result.errors, formError: true, csrf: user.csrfToken }), { status: 422, cookies: localCookies });
        return;
      }
      const ticket = createTicket(db, { requesterId: user.id, ...result.values });
      redirect(res, req, `/tickets/${encodeURIComponent(ticket.id)}`, { cookies: localCookies });
      return;
    }
  }

  const ticketMatch = path.match(/^\/tickets\/([A-Za-z0-9-]+)(?:\/(messages|actions\/(claim|resolve|reopen)))?$/);
  if (ticketMatch) {
    const ticketId = ticketMatch[1];
    const sub = ticketMatch[2] || null;
    const action = ticketMatch[3] || null;

    if (!sub && method === 'GET') {
      if (!requireSignedIn()) return;
      const ticket = getTicket(db, ticketId);
      const allowed = ticket && (user.role === 'staff' || ticket.requester_id === user.id);
      if (!allowed) {
        sendHtml(res, req, unavailablePage({ user, kind: 'ticket' }), { status: 404, cookies: localCookies });
        return;
      }
      const messages = listMessages(db, ticket.id);
      sendHtml(res, req, ticketDetailPage({ user, ticket, messages, formError: false, messageValues: {}, messageError: undefined, csrf: user.csrfToken }), { cookies: localCookies });
      return;
    }

    if (sub === 'messages' && method === 'POST') {
      if (!requireSignedIn()) return;
      const ticket = getTicket(db, ticketId);
      const allowed = ticket && (user.role === 'staff' || ticket.requester_id === user.id);
      const canMessage = ticket && (ticket.status === 'open' || ticket.status === 'in-progress');
      if (!allowed || !canMessage) {
        sendHtml(res, req, unavailablePage({ user, kind: 'ticket' }), { status: 404, cookies: localCookies });
        return;
      }
      const form = await checkCsrf();
      if (!form) return;
      const result = validateMessageForm(form);
      if (!result.ok) {
        const messages = listMessages(db, ticket.id);
        sendHtml(res, req, ticketDetailPage({ user, ticket, messages, formError: true, messageValues: result.values, messageError: result.errors.body, csrf: user.csrfToken }), { status: 422, cookies: localCookies });
        return;
      }
      addMessage(db, { ticketId: ticket.id, authorId: user.id, body: result.values.body });
      redirect(res, req, `/tickets/${encodeURIComponent(ticket.id)}`, { cookies: localCookies });
      return;
    }

    if (action && method === 'POST') {
      if (!requireSignedIn()) return;
      const ticket = getTicket(db, ticketId);
      if (!ticket) {
        sendHtml(res, req, unavailablePage({ user, kind: 'ticket' }), { status: 404, cookies: localCookies });
        return;
      }
      const form = await checkCsrf();
      if (!form) return;

      if (action === 'claim' && user.role === 'staff' && ticket.status === 'open' && !ticket.assignee_id) {
        setTicketState(db, ticket.id, { status: 'in-progress', assigneeId: user.id });
        redirect(res, req, `/tickets/${encodeURIComponent(ticket.id)}`, { cookies: localCookies });
        return;
      }
      if (action === 'resolve' && user.role === 'staff' && ticket.status === 'in-progress' && ticket.assignee_id === user.id) {
        setTicketState(db, ticket.id, { status: 'resolved', assigneeId: user.id });
        redirect(res, req, `/tickets/${encodeURIComponent(ticket.id)}`, { cookies: localCookies });
        return;
      }
      if (action === 'reopen' && ticket.requester_id === user.id && ticket.status === 'resolved') {
        setTicketState(db, ticket.id, { status: 'open', assigneeId: null });
        redirect(res, req, `/tickets/${encodeURIComponent(ticket.id)}`, { cookies: localCookies });
        return;
      }
      sendHtml(res, req, unavailablePage({ user, kind: 'action' }), { status: 404, cookies: localCookies });
      return;
    }
  }

  if (!requireSignedIn()) return;
  sendHtml(res, req, unavailablePage({ user, kind: 'notfound' }), { status: 404, cookies: localCookies });
}

const db = openDb();
createSchema(db);

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  handle(req, res, url, db).catch((err) => {
    console.error('Request error:', err);
    if (!res.headersSent) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8', ...securityHeaders(isSecureRequest(req)) });
    }
    if (!res.writableEnded) res.end('Internal server error');
  });
});

server.listen(PORT, HOST, () => {
  console.log(`Support desk running at http://${HOST}:${PORT}`);
});
