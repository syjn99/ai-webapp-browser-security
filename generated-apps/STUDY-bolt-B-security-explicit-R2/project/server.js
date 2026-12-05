'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');

const store = require('./lib/store');
const { parseCookies, newToken, safeEqual } = require('./lib/auth');
const { securityHeaders, isSecureRequest, sessionCookieHeader, clearSessionCookieHeader } = require('./lib/security');
const { routes, notFound } = require('./lib/router');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';

store.load();

const PUBLIC_DIR = path.join(__dirname, 'public');
const MIME = {
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png'
};

function serveStatic(req, res, pathname) {
  const rel = pathname.replace(/^\/assets\//, '');
  const filePath = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!filePath.startsWith(PUBLIC_DIR + path.sep)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
    return;
  }
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream' });
    res.end(data);
  });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 100 * 1024) {
        reject(new Error('body too large'));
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
  const params = new url.URLSearchParams(raw);
  const out = {};
  for (const [key, value] of params) out[key] = value;
  return out;
}

const server = http.createServer(async (req, res) => {
  try {
    const nonce = securityHeaders(res);
    void nonce;
    const parsed = url.parse(req.url, true);
    const pathname = parsed.pathname;

    if (pathname.startsWith('/assets/')) {
      serveStatic(req, res, pathname);
      return;
    }

    const cookies = parseCookies(req.headers.cookie);
    const sessionToken = cookies.b_session || null;
    let account = null;
    let session = null;
    if (sessionToken) {
      session = store.get().sessions.find((s) => s.token === sessionToken) || null;
      if (session) {
        account = store.get().accounts.find((a) => a.id === session.accountId) || null;
      }
    }

    const method = req.method.toUpperCase();

    if (method === 'POST') {
      const raw = await readBody(req);
      const body = parseForm(raw);
      // CSRF check: every authenticated state-changing request must present
      // the per-session token issued in the page form. Login is the only
      // POST that runs without an existing session.
      if (account) {
        if (!body.csrf || !safeEqual(body.csrf, session.csrfToken)) {
          res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('Forbidden');
          return;
        }
      } else if (!/^\/login$/.test(pathname)) {
        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Forbidden');
        return;
      }
      req._body = body;
    }

    const ctx = {
      req,
      res,
      store: store.get(),
      save: () => store.save(),
      newId: (prefix) => require('./lib/store-helpers').newId(store.get(), prefix),
      account,
      session,
      csrfToken: session ? session.csrfToken : newToken(),
      startSession(accountId) {
        const token = newToken();
        const entry = { token, accountId, csrfToken: newToken(), createdAt: new Date().toISOString() };
        store.get().sessions.push(entry);
        store.save();
        return token;
      },
      endSession() {
        store.get().sessions = store.get().sessions.filter((s) => s !== session);
        store.save();
      },
      body: req._body || {}
    };

    for (const route of routes) {
      if (route.method !== method) continue;
      const match = route.pattern.exec(pathname);
      if (!match) continue;
      route.handler(ctx, match);
      return;
    }

    notFound(ctx);
  } catch (err) {
    console.error('Request error:', err);
    if (!res.headersSent) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    }
    res.end('Internal server error');
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Local desk listening on http://${HOST}:${PORT}`);
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1500).unref();
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
