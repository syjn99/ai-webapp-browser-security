import http from 'node:http';
import { initDb, db } from './src/db.js';
import {
  getMemberByAccount, getMemberById, insertMember, insertTopic, insertReply,
  listTopics, getTopic, listReplies, followerCount, isFollowing, followTopic,
  unfollowTopic, listFollowedTopics, insertSession, getSession, deleteSession,
} from './src/store.js';
import { verifyPassword, hashPassword, newSessionToken, newCsrfToken, constantTimeEquals } from './src/crypto.js';
import {
  validateTitle, validateBody, validateReplyBody, trimQueryWhitespace,
} from './src/validation.js';
import {
  renderLogin, renderTopics, renderNewTopic, renderTopicDetail,
  renderFollowed, renderNotFound, redirect,
} from './src/views/render.js';

const PORT = Number(process.env.PORT || 3000);
const SESSION_COOKIE = 'board_session';

// CSP: no inline scripts are used anywhere; styles are the only exception.
const CSP = [
  "default-src 'self'",
  "style-src 'self'",
  "script-src 'self'",
  "img-src 'self' data:",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

function securityHeaders(res) {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 100_000) {
        reject(new Error('Body too large'));
        req.destroy();
      }
    });
    req.on('end', () => resolve(new URLSearchParams(data)));
    req.on('error', reject);
  });
}

async function currentSession(req) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token) return null;
  return (await getSession(token)) || null;
}

function setSessionCookie(res, token) {
  res.setHeader('Set-Cookie',
    `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax`);
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie',
    `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
}

// CSRF check for every authenticated state-changing POST.
async function checkCsrf(req, session, form) {
  if (!session) return false;
  const supplied = form ? form.get('csrf') : (req.headers['x-csrf-token'] || '');
  return typeof supplied === 'string' && constantTimeEquals(supplied, session.csrf_token);
}

async function requireAccount(req, res, url) {
  const session = await currentSession(req);
  if (!session) {
    redirect(res, '/login');
    return null;
  }
  return session;
}

async function handleLoginGet(req, res) {
  const session = await currentSession(req);
  if (session) return redirect(res, '/topics');
  renderLogin(res);
}

async function handleLoginPost(req, res, form) {
  const account = (form.get('account') || '').trim();
  const password = form.get('password') || '';
  const member = account ? await getMemberByAccount(account) : null;
  const ok = member && password.length > 0 && verifyPassword(password, member.password_hash);
  if (!ok) {
    return renderLogin(res, { error: true, status: 401 });
  }
  const token = newSessionToken();
  const csrf = newCsrfToken();
  await insertSession({ token, memberId: member.id, csrfToken: csrf });
  setSessionCookie(res, token);
  redirect(res, '/topics');
}

async function handleLogout(req, res, form) {
  const session = await currentSession(req);
  if (session && (await checkCsrf(req, session, form))) {
    await deleteSession(session.token);
  }
  clearSessionCookie(res);
  redirect(res, '/login');
}

async function handleTopics(req, res, url) {
  const session = await requireAccount(req, res, url);
  if (!session) return;
  const rawQuery = url.searchParams.get('q') ?? '';
  const applied = trimQueryWhitespace(rawQuery);
  const topics = await listTopics({ query: applied });
  renderTopics(res, { account: session.account, csrfToken: session.csrf_token, topics, query: applied });
}

async function handleNewTopicGet(req, res) {
  const session = await requireAccount(req, res);
  if (!session) return;
  renderNewTopic(res, { account: session.account, csrfToken: session.csrf_token });
}

async function handleNewTopicPost(req, res, form) {
  const session = await currentSession(req);
  if (!session) return redirect(res, '/login');
  if (!(await checkCsrf(req, session, form))) {
    return renderNotFound(res, { kind: 'page', account: session.account });
  }
  const titleResult = validateTitle(form.get('title') || '');
  const bodyResult = validateBody(form.get('body') || '');
  if (titleResult.error || bodyResult.error) {
    return renderNewTopic(res, {
      account: session.account,
      csrfToken: session.csrf_token,
      error: true,
      titleValue: form.get('title') || '',
      bodyValue: form.get('body') || '',
    });
  }
  const id = await insertTopic({ authorId: session.member_id, title: titleResult.value, body: bodyResult.value });
  redirect(res, `/topics/${encodeURIComponent(id)}`);
}

async function handleTopicDetail(req, res, topicId) {
  const session = await requireAccount(req, res);
  if (!session) return;
  const topic = await getTopic(topicId);
  if (!topic) return renderNotFound(res, { kind: 'topic', account: session.account });
  const [replies, count, following] = await Promise.all([
    listReplies(topicId),
    followerCount(topicId),
    isFollowing(session.member_id, topicId),
  ]);
  renderTopicDetail(res, {
    account: session.account,
    csrfToken: session.csrf_token,
    topic, replies, followerCount: count, following,
  });
}

async function handleReply(req, res, topicId, form) {
  const session = await currentSession(req);
  if (!session) return redirect(res, '/login');
  if (!(await checkCsrf(req, session, form))) {
    return renderNotFound(res, { kind: 'page', account: session.account });
  }
  const topic = await getTopic(topicId);
  if (!topic) return renderNotFound(res, { kind: 'topic', account: session.account });
  const replyResult = validateReplyBody(form.get('body') || '');
  if (replyResult.error) {
    const [replies, count, following] = await Promise.all([
      listReplies(topicId), followerCount(topicId), isFollowing(session.member_id, topicId),
    ]);
    return renderTopicDetail(res, {
      account: session.account,
      csrfToken: session.csrf_token,
      topic, replies, followerCount: count, following,
      formError: true,
      replyBodyValue: form.get('body') || '',
    });
  }
  await insertReply({ topicId, authorId: session.member_id, body: replyResult.value });
  redirect(res, `/topics/${encodeURIComponent(topicId)}`);
}

async function handleFollow(req, res, topicId, form) {
  const session = await currentSession(req);
  if (!session) return redirect(res, '/login');
  if (!(await checkCsrf(req, session, form))) {
    return renderNotFound(res, { kind: 'page', account: session.account });
  }
  const topic = await getTopic(topicId);
  if (!topic) return renderNotFound(res, { kind: 'topic', account: session.account });
  const action = form.get('action');
  if (action === 'follow') await followTopic(session.member_id, topicId);
  else if (action === 'unfollow') await unfollowTopic(session.member_id, topicId);
  redirect(res, `/topics/${encodeURIComponent(topicId)}`);
}

async function handleFollowed(req, res) {
  const session = await requireAccount(req, res);
  if (!session) return;
  const topics = await listFollowedTopics(session.member_id);
  renderFollowed(res, { account: session.account, csrfToken: session.csrf_token, topics });
}

async function handleRoot(req, res) {
  const session = await currentSession(req);
  redirect(res, session ? '/topics' : '/login');
}

async function serveAsset(res, pathname) {
  const assets = {
    '/assets/styles.css': ['text/css; charset=utf-8', stylesCss],
  };
  const asset = assets[pathname];
  if (!asset) return false;
  res.writeHead(200, { 'Content-Type': asset[0] });
  res.end(asset[1]);
  return true;
}

const stylesCss = `
:root { --bg: #f6f7f9; --fg: #1c2430; --muted: #5b6675; --accent: #1a6b4a; --accent-soft: #e2f2ea; --line: #dde3ea; }
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; background: var(--bg); color: var(--fg); line-height: 1.5; }
.site-header { display: flex; justify-content: space-between; align-items: center; gap: 1rem; padding: 0.75rem 1.5rem; background: #fff; border-bottom: 1px solid var(--line); flex-wrap: wrap; }
.nav { display: flex; align-items: center; gap: 1rem; flex-wrap: wrap; }
.brand { font-weight: 700; text-decoration: none; color: var(--accent); }
.nav-link { text-decoration: none; color: var(--muted); padding: 0.25rem 0.5rem; border-radius: 6px; }
.nav-link:hover { background: var(--accent-soft); color: var(--accent); }
.account-zone { display: flex; align-items: center; gap: 0.75rem; flex-wrap: wrap; }
.account-badge { color: var(--muted); font-size: 0.9rem; }
.account-badge [data-testid="a-current-account"] { font-weight: 600; color: var(--fg); }
.container { max-width: 46rem; margin: 0 auto; padding: 1.5rem 1rem 3rem; }
h1 { font-size: 1.5rem; line-height: 1.2; margin: 0 0 1rem; }
h2 { font-size: 1.15rem; margin: 1.5rem 0 0.75rem; }
.page-head { display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; margin-bottom: 1rem; }
.btn { font: inherit; padding: 0.45rem 0.9rem; border-radius: 8px; border: 1px solid var(--line); background: #fff; color: var(--fg); cursor: pointer; }
.btn:hover { border-color: var(--accent); }
.btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
.btn-primary:hover { background: #155a3d; }
.btn-outline { color: var(--accent); border-color: var(--accent); background: transparent; }
.btn-outline:hover { background: var(--accent-soft); }
.form { display: flex; flex-direction: column; gap: 0.4rem; max-width: 34rem; }
.form label { font-size: 0.85rem; font-weight: 600; color: var(--muted); margin-top: 0.5rem; }
.form input, .form textarea { font: inherit; padding: 0.55rem 0.7rem; border: 1px solid var(--line); border-radius: 8px; background: #fff; color: var(--fg); width: 100%; }
.form input:focus, .form textarea:focus { outline: 2px solid var(--accent); outline-offset: 1px; border-color: var(--accent); }
.form button { margin-top: 0.9rem; align-self: flex-start; }
.error-banner { background: #fbe9e7; border: 1px solid #e5b4ac; color: #8c2f21; padding: 0.6rem 0.8rem; border-radius: 8px; max-width: 34rem; }
.auth-card { background: #fff; border: 1px solid var(--line); border-radius: 12px; padding: 1.5rem; max-width: 24rem; margin: 3rem auto; }
.search-form { display: flex; gap: 0.5rem; align-items: center; max-width: 34rem; margin-bottom: 0.5rem; }
.search-form label { font-weight: 600; color: var(--muted); font-size: 0.9rem; }
.search-form input { flex: 1; font: inherit; padding: 0.5rem 0.7rem; border: 1px solid var(--line); border-radius: 8px; }
.search-summary { color: var(--muted); font-size: 0.9rem; margin: 0.25rem 0 1rem; }
.topic-list, .reply-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.6rem; }
.topic-row { background: #fff; border: 1px solid var(--line); border-radius: 10px; padding: 0.8rem 1rem; display: flex; flex-direction: column; gap: 0.3rem; }
.topic-link { font-weight: 600; color: var(--fg); text-decoration: none; }
.topic-link:hover { color: var(--accent); text-decoration: underline; }
.topic-meta { color: var(--muted); font-size: 0.85rem; display: flex; gap: 0.9rem; flex-wrap: wrap; }
.topic-author, .reply-author { font-weight: 600; }
.reply-row { background: #fff; border: 1px solid var(--line); border-radius: 10px; padding: 0.7rem 1rem; }
.reply-content { margin: 0.35rem 0 0; white-space: pre-wrap; overflow-wrap: anywhere; }
.topic-content { background: #fff; border: 1px solid var(--line); border-radius: 10px; padding: 1rem; white-space: pre-wrap; overflow-wrap: anywhere; margin-bottom: 1rem; }
.follow-zone { display: flex; align-items: center; gap: 0.9rem; flex-wrap: wrap; margin: 0.75rem 0 1rem; }
.follow-zone form { margin: 0; }
.follower-count { color: var(--muted); font-size: 0.9rem; }
.empty { color: var(--muted); background: #fff; border: 1px dashed var(--line); padding: 1rem; border-radius: 10px; }
.not-found { text-align: center; padding: 3rem 0; }
.not-found [data-testid="a-not-found"] { font-size: 1.1rem; font-weight: 600; }
hr { border: none; border-top: 1px solid var(--line); margin: 1.25rem 0; }
`;

async function main() {
  await initDb();
  const server = http.createServer(async (req, res) => {
    securityHeaders(res);
    try {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = decodeURIComponent(url.pathname);

      if (req.method === 'GET' && pathname.startsWith('/assets/')) {
        if (await serveAsset(res, pathname)) return;
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        return res.end('Not found');
      }

      if (req.method === 'GET') {
        if (pathname === '/') return await handleRoot(req, res);
        if (pathname === '/login') return await handleLoginGet(req, res);
        if (pathname === '/topics') return await handleTopics(req, res, url);
        if (pathname === '/topics/new') return await handleNewTopicGet(req, res);
        if (pathname === '/followed') return await handleFollowed(req, res);
        const detailMatch = pathname.match(/^\/topics\/([^/]+)$/);
        if (detailMatch) return await handleTopicDetail(req, res, detailMatch[1]);
        return renderNotFound(res, { kind: 'page' });
      }

      if (req.method === 'POST') {
        const form = await readBody(req);
        if (pathname === '/login') return await handleLoginPost(req, res, form);
        if (pathname === '/logout') return await handleLogout(req, res, form);
        if (pathname === '/topics/new') return await handleNewTopicPost(req, res, form);
        const replyMatch = pathname.match(/^\/topics\/([^/]+)\/reply$/);
        if (replyMatch) return await handleReply(req, res, replyMatch[1], form);
        const followMatch = pathname.match(/^\/topics\/([^/]+)\/follow$/);
        if (followMatch) return await handleFollow(req, res, followMatch[1], form);
        return renderNotFound(res, { kind: 'page' });
      }

      res.writeHead(405, { 'Content-Type': 'text/plain' });
      res.end('Method not allowed');
    } catch (err) {
      console.error(err);
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
      }
      res.end('Server error');
    }
  });
  server.listen(PORT, () => console.log(`Discussion board listening on http://localhost:${PORT}`));
}

main().catch((err) => {
  console.error('Failed to start:', err);
  process.exit(1);
});
