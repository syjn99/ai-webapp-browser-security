import { createServer, IncomingMessage, ServerResponse } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize, resolve } from 'node:path';
import { URL } from 'node:url';
import {
  memberForToken,
  verifyPassword,
  createSession,
  deleteSession,
  listTopics,
  getTopicDetail,
  createTopic,
  createReply,
  setFollowing,
  followedTopics,
} from './logic';
import { readStore } from './store';
import { statusFor, ApiError } from './shared';

const PORT = Number(process.env.PORT ?? 3000);
const HOST = process.env.HOST ?? '127.0.0.1';
const DIST_DIR = resolve(process.env.DIST_DIR ?? 'dist');

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.map': 'application/json',
};

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendError(res: ServerResponse, err: ApiError): void {
  sendJson(res, statusFor(err), err);
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > 1_000_000) {
        reject(new Error('payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolvePromise(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function tokenFrom(req: IncomingMessage): string | undefined {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) return auth.slice('Bearer '.length);
  const cookie = req.headers.cookie;
  if (!cookie) return undefined;
  for (const part of cookie.split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name === 'session_token') return decodeURIComponent(rest.join('='));
  }
  return undefined;
}

function memberFrom(req: IncomingMessage) {
  return memberForToken(tokenFrom(req));
}

async function handleApi(req: IncomingMessage, res: ServerResponse, url: URL): Promise<boolean> {
  if (!url.pathname.startsWith('/api/')) return false;
  const method = req.method ?? 'GET';
  const path = url.pathname.slice('/api'.length);

  try {
    // ---- auth ----
    if (method === 'POST' && path === '/auth/login') {
      const raw = await readBody(req);
      let body: { account?: string; password?: string };
      try {
        body = JSON.parse(raw);
      } catch {
        sendError(res, { error: 'invalid_signin' });
        return true;
      }
      const account = typeof body.account === 'string' ? body.account.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';
      const store = readStore();
      const member = store.members.find((m) => m.account === account);
      if (!member || !password || !verifyPassword(member.id, password)) {
        sendError(res, { error: 'invalid_signin' });
        return true;
      }
      const session = createSession(member.id);
      sendJson(res, 200, { member: { id: member.id, account: member.account, displayName: member.displayName }, token: session.token });
      return true;
    }

    if (method === 'POST' && path === '/auth/logout') {
      const token = tokenFrom(req);
      if (token) deleteSession(token);
      sendJson(res, 200, { ok: true });
      return true;
    }

    if (method === 'GET' && path === '/auth/me') {
      const member = memberFrom(req);
      if (!member) {
        sendError(res, { error: 'unauthorized' });
        return true;
      }
      sendJson(res, 200, { member: { id: member.id, account: member.account, displayName: member.displayName } });
      return true;
    }

    // Everything below requires a signed-in member.
    const member = memberFrom(req);
    if (!member) {
      sendError(res, { error: 'unauthorized' });
      return true;
    }

    if (method === 'GET' && path === '/topics') {
      const store = readStore();
      const q = typeof url.searchParams.get('q') === 'string' ? (url.searchParams.get('q') as string) : '';
      sendJson(res, 200, { rows: listTopics(store, q) });
      return true;
    }

    if (method === 'POST' && path === '/topics') {
      const raw = await readBody(req);
      let body: { title?: string; body?: string };
      try {
        body = JSON.parse(raw);
      } catch {
        sendError(res, { error: 'validation', fields: [] });
        return true;
      }
      const store = readStore();
      const result = createTopic(store, member.id, String(body.title ?? ''), String(body.body ?? ''));
      if (!result.ok) {
        sendError(res, result.error!);
        return true;
      }
      sendJson(res, 201, { id: result.value });
      return true;
    }

    if (method === 'GET' && path === '/followed') {
      const store = readStore();
      sendJson(res, 200, { rows: followedTopics(store, member.id) });
      return true;
    }

    {
      const topicMatch = path.match(/^\/topics\/([^/]+)$/);
      if (topicMatch && method === 'GET') {
        const store = readStore();
        const detail = getTopicDetail(store, decodeURIComponent(topicMatch[1]), member.id);
        if (!detail) {
          sendError(res, { error: 'not_found' });
          return true;
        }
        sendJson(res, 200, detail);
        return true;
      }

      const replyMatch = path.match(/^\/topics\/([^/]+)\/replies$/);
      if (replyMatch && method === 'POST') {
        const raw = await readBody(req);
        let body: { body?: string };
        try {
          body = JSON.parse(raw);
        } catch {
          sendError(res, { error: 'validation', fields: [] });
          return true;
        }
        const store = readStore();
        const topicId = decodeURIComponent(replyMatch[1]);
        if (!store.topics.some((t) => t.id === topicId)) {
          sendError(res, { error: 'not_found' });
          return true;
        }
        const result = createReply(store, topicId, member.id, String(body.body ?? ''));
        if (!result.ok) {
          sendError(res, result.error!);
          return true;
        }
        sendJson(res, 201, { id: result.value });
        return true;
      }

      const followMatch = path.match(/^\/topics\/([^/]+)\/follow$/);
      if (followMatch && method === 'PUT') {
        const raw = await readBody(req);
        let body: { following?: boolean };
        try {
          body = JSON.parse(raw);
        } catch {
          sendError(res, { error: 'validation', fields: [] });
          return true;
        }
        const store = readStore();
        const topicId = decodeURIComponent(followMatch[1]);
        const ok = setFollowing(store, member.id, topicId, body.following === true);
        if (!ok) {
          sendError(res, { error: 'not_found' });
          return true;
        }
        const detail = getTopicDetail(readStore(), topicId, member.id);
        sendJson(res, 200, {
          following: detail?.following ?? false,
          followerCount: detail?.followerCount ?? 0,
        });
        return true;
      }
    }

    sendError(res, { error: 'not_found' });
    return true;
  } catch (err) {
    console.error('API error', err);
    sendJson(res, 500, { error: 'internal' });
    return true;
  }
}

async function serveStatic(res: ServerResponse, pathname: string): Promise<void> {
  let filePath = normalize(join(DIST_DIR, pathname === '/' ? 'index.html' : pathname));
  if (!filePath.startsWith(DIST_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }
  try {
    const s = await stat(filePath);
    if (s.isDirectory()) filePath = join(filePath, 'index.html');
  } catch {
    // SPA fallback: serve index.html for client-side routes
    filePath = join(DIST_DIR, 'index.html');
  }
  try {
    const content = await readFile(filePath);
    const type = MIME[extname(filePath)] ?? 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-cache' });
    res.end(content);
  } catch {
    res.writeHead(404);
    res.end('Not found');
  }
}

const server = createServer((req, res) => {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
  handleApi(req, res, url).then((handled) => {
    if (!handled) return serveStatic(res, url.pathname);
  });
});

server.listen(PORT, HOST, () => {
  console.log(`Discussion board running at http://${HOST}:${PORT}`);
});
