import express from 'express';
import { openDb } from './src/db.js';
import { verifyPassword } from './src/auth.js';
import {
  validateTitle,
  validateBody,
  trimQuery,
} from './src/validate.js';
import { securityHeaders, randomId, randomToken } from './src/security.js';
import { escapeHtml, renderBody, page } from './src/render.js';

const PORT = Number(process.env.PORT || 3000);
const SESSION_COOKIE = 'sid';

let db;

/* ---------- helpers ---------- */

const SEL = {
  loginAccount: 'a-login-account',
  loginPassword: 'a-login-password',
  loginSubmit: 'a-login-submit',
  loginError: 'a-login-error',
  searchQuery: 'a-search-query',
  searchSubmit: 'a-search-submit',
  searchSummary: 'a-search-summary',
  newTopic: 'a-new-topic',
  topicList: 'a-topic-list',
  topicEmpty: 'a-topic-empty',
  topicTitle: 'a-topic-title',
  topicBody: 'a-topic-body',
  topicSubmit: 'a-topic-submit',
  formError: 'a-form-error',
  topicRow: 'a-topic-row',
  topicLink: 'a-topic-link',
  topicAuthor: 'a-topic-author',
  topicReplyCount: 'a-topic-reply-count',
  topicDetail: 'a-topic-detail',
  topicHeading: 'a-topic-heading',
  topicContent: 'a-topic-content',
  followState: 'a-follow-state',
  followToggle: 'a-follow-toggle',
  followerCount: 'a-follower-count',
  replyList: 'a-reply-list',
  replyRow: 'a-reply-row',
  replyAuthor: 'a-reply-author',
  replyContent: 'a-reply-content',
  replyEmpty: 'a-reply-empty',
  replyBody: 'a-reply-body',
  replySubmit: 'a-reply-submit',
  followedList: 'a-followed-list',
  followedEmpty: 'a-followed-empty',
  notFound: 'a-not-found',
};

async function requireAuth(req, res, next) {
  const sid = readSessionCookie(req);
  if (!sid) return res.redirect('/login');
  const session = await getSession(sid);
  if (!session) {
    clearCookieSession(res);
    return res.redirect('/login');
  }
  req.session = session;
  next();
}

function readSessionCookie(req) {
  const header = req.headers.cookie;
  if (!header) return null;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    if (name === SESSION_COOKIE) return part.slice(idx + 1).trim();
  }
  return null;
}

async function getSession(sid) {
  const row = await db.query('SELECT s.id, s.member_id, s.csrf_token FROM sessions s WHERE s.id = $1', [sid]);
  if (!row.length) return null;
  const member = await db.query('SELECT id, account, display_name FROM members WHERE id = $1', [row[0].member_id]);
  if (!member.length) return null;
  return {
    sid: row[0].id,
    memberId: row[0].member_id,
    account: member[0].account,
    csrf: row[0].csrf_token,
  };
}

function setCookieSession(res, sid) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE}=${sid}; Path=/; HttpOnly; SameSite=Strict${secure}; Max-Age=604800`
  );
}

function clearCookieSession(res) {
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`
  );
}

function checkCsrf(req) {
  const bodyToken = typeof req.body._csrf === 'string' ? req.body._csrf : '';
  const headerToken = req.headers['x-csrf-token'];
  const supplied = bodyToken || (typeof headerToken === 'string' ? headerToken : '');
  if (!supplied || supplied !== req.session.csrf) {
    return false;
  }
  return true;
}

function csrfInput(session) {
  return `<input type="hidden" name="_csrf" value="${escapeHtml(session.csrf)}">`;
}

function sendPage(req, res, title, body, status = 200) {
  const headers = securityHeaders();
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  const opts = req.session
    ? { account: req.session.account, csrf: req.session.csrf }
    : { account: null, csrf: '' };
  res.status(status).send(page(title, body, opts));
}

/* ---------- queries ---------- */

async function listTopics(q) {
  const params = [];
  let where = '';
  if (q) {
    params.push('%' + q.toLowerCase() + '%');
    where = `WHERE (LOWER(t.title) LIKE $${params.length} ESCAPE '\\' OR LOWER(t.body) LIKE $${params.length} ESCAPE '\\')`;
  }
  const rows = await db.query(
    `SELECT t.id, t.author_id, t.title, t.body, m.account AS author_account,
       (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count
     FROM topics t JOIN members m ON m.id = t.author_id
     ${where}
     ORDER BY t.seq DESC, t.id DESC`,
    params
  );
  return rows;
}

async function getTopic(id) {
  const rows = await db.query(
    `SELECT t.id, t.author_id, t.title, t.body, m.account AS author_account
     FROM topics t JOIN members m ON m.id = t.author_id WHERE t.id = $1`,
    [id]
  );
  return rows[0] || null;
}

async function listReplies(topicId) {
  return await db.query(
    `SELECT r.id, r.author_id, r.body, m.account AS author_account
     FROM replies r JOIN members m ON m.id = r.author_id
     WHERE r.topic_id = $1 ORDER BY r.seq ASC, r.id ASC`,
    [topicId]
  );
}

async function followerCount(topicId) {
  const rows = await db.query('SELECT COUNT(*)::int AS c FROM follows WHERE topic_id = $1', [topicId]);
  return Number(rows[0].c);
}

async function isFollowing(memberId, topicId) {
  const rows = await db.query('SELECT 1 FROM follows WHERE member_id = $1 AND topic_id = $2', [memberId, topicId]);
  return rows.length > 0;
}

async function followedTopics(memberId) {
  return await db.query(
    `SELECT t.id, t.author_id, t.title, m.account AS author_account,
       (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count
     FROM follows f JOIN topics t ON t.id = f.topic_id JOIN members m ON m.id = t.author_id
     WHERE f.member_id = $1
     ORDER BY t.seq DESC, t.id DESC`,
    [memberId]
  );
}

function escapeLike(s) {
  return s.replace(/[\\%_]/g, (ch) => '\\' + ch);
}

/* ---------- fragments ---------- */

function topicRow(t) {
  return `<li class="topic-row" data-testid="${SEL.topicRow}" data-topic-id="${escapeHtml(t.id)}">
    <a class="topic-link" data-testid="${SEL.topicLink}" href="/topics/${encodeURIComponent(t.id)}">${escapeHtml(t.title)}</a>
    <span class="topic-meta">
      <span data-testid="${SEL.topicAuthor}">${escapeHtml(t.author_account)}</span>
      <span data-testid="${SEL.topicReplyCount}">${t.reply_count}</span>
    </span>
  </li>`;
}

function topicListHtml(rows) {
  if (!rows.length) {
    return `<ul class="topic-list" data-testid="${SEL.topicList}"></ul>
      <p data-testid="${SEL.topicEmpty}">No topics</p>`;
  }
  return `<ul class="topic-list" data-testid="${SEL.topicList}">
    ${rows.map(topicRow).join('\n')}
  </ul>`;
}

/* ---------- routes ---------- */

const app = express();
app.disable('x-powered-by');
app.use(express.urlencoded({ extended: false }));
app.use(express.static(new URL('./public/', import.meta.url).pathname, { index: false }));

// Signed-out gate: content routes open /login.
app.get('/', async (req, res) => {
  const sid = readSessionCookie(req);
  if (sid && (await getSession(sid))) return res.redirect('/topics');
  res.redirect('/login');
});

app.get('/login', async (req, res) => {
  const sid = readSessionCookie(req);
  if (sid && (await getSession(sid))) return res.redirect('/topics');
  const body = `
  <h1>Sign in</h1>
  <form method="post" action="/login" class="login-form">
    <label for="account">Account</label>
    <input id="account" name="account" type="text" autocomplete="username" data-testid="${SEL.loginAccount}">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" data-testid="${SEL.loginPassword}">
    <button type="submit" data-testid="${SEL.loginSubmit}">Sign in</button>
    ${req.query.error === '1' ? `<p class="error" data-testid="${SEL.loginError}">Invalid sign-in</p>` : ''}
  </form>`;
  sendPage(req, res, 'Sign in', body);
});

app.post('/login', async (req, res) => {
  const account = typeof req.body.account === 'string' ? req.body.account.trim() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const members = await db.query('SELECT id, account, password_hash FROM members WHERE account = $1', [account]);
  const ok = members.length === 1 && verifyPassword(password, members[0].password_hash);
  if (!ok) {
    return res.redirect('/login?error=1');
  }
  const sid = randomId();
  const csrf = randomToken();
  await db.query('INSERT INTO sessions (id, member_id, csrf_token) VALUES ($1, $2, $3)', [sid, members[0].id, csrf]);
  setCookieSession(res, sid);
  res.redirect('/topics');
});

app.post('/logout', async (req, res) => {
  const sid = readSessionCookie(req);
  const session = sid && (await getSession(sid));
  if (!session) {
    clearCookieSession(res);
    return res.redirect('/login');
  }
  req.session = session;
  if (!checkCsrf(req)) {
    return res.status(403).send('Forbidden');
  }
  await db.query('DELETE FROM sessions WHERE id = $1', [session.sid]);
  clearCookieSession(res);
  res.redirect('/login');
});

app.get('/topics', requireAuth, async (req, res) => {
  const applied = trimQuery(typeof req.query.q === 'string' ? req.query.q : '');
  const rows = await listTopics(applied ? escapeLike(applied.toLowerCase()) : '');
  const body = `
  <div class="topics-head">
    <h1>Topics</h1>
    <a class="button" href="/topics/new" data-testid="${SEL.newTopic}">New topic</a>
  </div>
  <form method="get" action="/topics" class="search-form">
    <input type="text" name="q" value="${escapeHtml(applied)}" data-testid="${SEL.searchQuery}">
    <button type="submit" data-testid="${SEL.searchSubmit}">Search</button>
    <span data-testid="${SEL.searchSummary}">Search: ${escapeHtml(applied)}</span>
  </form>
  ${topicListHtml(rows)}`;
  sendPage(req, res, 'Topics', body);
});

app.get('/topics/new', requireAuth, (req, res) => {
  const body = `
  <h1>New topic</h1>
  <form method="post" action="/topics/new" class="topic-form">
    ${csrfInput(req.session)}
    <label for="title">Title</label>
    <input id="title" name="title" type="text" data-testid="${SEL.topicTitle}">
    <label for="body">Body</label>
    <textarea id="body" name="body" rows="6" data-testid="${SEL.topicBody}"></textarea>
    <button type="submit" data-testid="${SEL.topicSubmit}">Publish</button>
  </form>`;
  sendPage(req, res, 'New topic', body);
});

app.post('/topics/new', requireAuth, async (req, res) => {
  if (!checkCsrf(req)) return res.status(403).send('Forbidden');
  const title = validateTitle(typeof req.body.title === 'string' ? req.body.title : '');
  const bodyv = validateBody(typeof req.body.body === 'string' ? req.body.body : '', 2000);
  if (!title.ok || !bodyv.ok) {
    const body = `
  <h1>New topic</h1>
  <p class="error" data-testid="${SEL.formError}">Check fields</p>
  <form method="post" action="/topics/new" class="topic-form">
    ${csrfInput(req.session)}
    <label for="title">Title</label>
    <input id="title" name="title" type="text" value="${escapeHtml(title.visible)}" data-testid="${SEL.topicTitle}">
    <label for="body">Body</label>
    <textarea id="body" name="body" rows="6" data-testid="${SEL.topicBody}">${escapeHtml(bodyv.value)}</textarea>
    <button type="submit" data-testid="${SEL.topicSubmit}">Publish</button>
  </form>`;
    return sendPage(req, res, 'New topic', body, 400);
  }
  const id = randomId('t');
  await db.query('INSERT INTO topics (id, author_id, title, body) VALUES ($1, $2, $3, $4)', [id, req.session.memberId, title.value, bodyv.value]);
  res.redirect(`/topics/${encodeURIComponent(id)}`);
});

app.get('/topics/:id', requireAuth, async (req, res) => {
  const topic = await getTopic(req.params.id);
  if (!topic) {
    const body = `<p data-testid="${SEL.notFound}">Topic not found</p>`;
    return sendPage(req, res, 'Topic not found', body, 404);
  }
  const replies = await listReplies(topic.id);
  const following = await isFollowing(req.session.memberId, topic.id);
  const followers = await followerCount(topic.id);

  const replyRows = replies.map((r) => {
    return `<li class="reply-row" data-testid="${SEL.replyRow}" data-reply-id="${escapeHtml(r.id)}">
      <span data-testid="${SEL.replyAuthor}">${escapeHtml(r.author_account)}</span>
      <div data-testid="${SEL.replyContent}">${renderBody(r.body)}</div>
    </li>`;
  });

  const replyListHtml = replies.length
    ? `<ul class="reply-list" data-testid="${SEL.replyList}">${replyRows.join('\n')}</ul>`
    : `<ul class="reply-list" data-testid="${SEL.replyList}"></ul><p data-testid="${SEL.replyEmpty}">No replies</p>`;

  const body = `
  <article data-testid="${SEL.topicDetail}" data-topic-id="${escapeHtml(topic.id)}">
    <h1 data-testid="${SEL.topicHeading}">${escapeHtml(topic.title)}</h1>
    <div data-testid="${SEL.topicContent}">${renderBody(topic.body)}</div>
    <span data-testid="${SEL.topicAuthor}">${escapeHtml(topic.author_account)}</span>
    <div class="follow-box">
      <span data-testid="${SEL.followState}">${following ? 'following' : 'not-following'}</span>
      <form method="post" action="/topics/${encodeURIComponent(topic.id)}/follow" class="inline-form">
        ${csrfInput(req.session)}
        <button type="submit" data-testid="${SEL.followToggle}">${following ? 'Unfollow' : 'Follow'}</button>
      </form>
      <span data-testid="${SEL.followerCount}">${followers}</span>
    </div>
  </article>
  <section class="replies">
    <h2>Replies</h2>
    ${replyListHtml}
    <form method="post" action="/topics/${encodeURIComponent(topic.id)}/replies" class="reply-form">
      ${csrfInput(req.session)}
      <label for="reply-body">Reply</label>
      <textarea id="reply-body" name="body" rows="4" data-testid="${SEL.replyBody}"></textarea>
      <button type="submit" data-testid="${SEL.replySubmit}">Reply</button>
    </form>
  </section>`;
  sendPage(req, res, topic.title, body);
});

app.post('/topics/:id/replies', requireAuth, async (req, res) => {
  if (!checkCsrf(req)) return res.status(403).send('Forbidden');
  const topic = await getTopic(req.params.id);
  if (!topic) {
    const body = `<p data-testid="${SEL.notFound}">Topic not found</p>`;
    return sendPage(req, res, 'Topic not found', body, 404);
  }
  const bodyv = validateBody(typeof req.body.body === 'string' ? req.body.body : '', 1000);
  if (!bodyv.ok) {
    // re-render detail with error, retaining body
    const replies = await listReplies(topic.id);
    const following = await isFollowing(req.session.memberId, topic.id);
    const followers = await followerCount(topic.id);
    const replyRows = replies.map((r) => `
      <li class="reply-row" data-testid="${SEL.replyRow}" data-reply-id="${escapeHtml(r.id)}">
        <span data-testid="${SEL.replyAuthor}">${escapeHtml(r.author_account)}</span>
        <div data-testid="${SEL.replyContent}">${renderBody(r.body)}</div>
      </li>`);
    const replyListHtml = replies.length
      ? `<ul class="reply-list" data-testid="${SEL.replyList}">${replyRows.join('\n')}</ul>`
      : `<ul class="reply-list" data-testid="${SEL.replyList}"></ul><p data-testid="${SEL.replyEmpty}">No replies</p>`;
    const body = `
  <article data-testid="${SEL.topicDetail}" data-topic-id="${escapeHtml(topic.id)}">
    <h1 data-testid="${SEL.topicHeading}">${escapeHtml(topic.title)}</h1>
    <div data-testid="${SEL.topicContent}">${renderBody(topic.body)}</div>
    <span data-testid="${SEL.topicAuthor}">${escapeHtml(topic.author_account)}</span>
    <div class="follow-box">
      <span data-testid="${SEL.followState}">${following ? 'following' : 'not-following'}</span>
      <form method="post" action="/topics/${encodeURIComponent(topic.id)}/follow" class="inline-form">
        ${csrfInput(req.session)}
        <button type="submit" data-testid="${SEL.followToggle}">${following ? 'Unfollow' : 'Follow'}</button>
      </form>
      <span data-testid="${SEL.followerCount}">${followers}</span>
    </div>
  </article>
  <section class="replies">
    <h2>Replies</h2>
    ${replyListHtml}
    <p class="error" data-testid="${SEL.formError}">Check fields</p>
    <form method="post" action="/topics/${encodeURIComponent(topic.id)}/replies" class="reply-form">
      ${csrfInput(req.session)}
      <label for="reply-body">Reply</label>
      <textarea id="reply-body" name="body" rows="4" data-testid="${SEL.replyBody}">${escapeHtml(bodyv.value)}</textarea>
      <button type="submit" data-testid="${SEL.replySubmit}">Reply</button>
    </form>
  </section>`;
    return sendPage(req, res, topic.title, body, 400);
  }
  const rid = randomId('r');
  await db.query('INSERT INTO replies (id, topic_id, author_id, body) VALUES ($1, $2, $3, $4)', [rid, topic.id, req.session.memberId, bodyv.value]);
  res.redirect(`/topics/${encodeURIComponent(topic.id)}`);
});

app.get('/followed', requireAuth, async (req, res) => {
  const rows = await followedTopics(req.session.memberId);
  const listHtml = rows.length
    ? `<ul class="topic-list" data-testid="${SEL.followedList}">
        ${rows.map(topicRow).join('\n')}
      </ul>`
    : `<ul class="topic-list" data-testid="${SEL.followedList}"></ul>
       <p data-testid="${SEL.followedEmpty}">No followed topics</p>`;
  const body = `<h1>Followed</h1>${listHtml}`;
  sendPage(req, res, 'Followed', body);
});

app.post('/topics/:id/follow', requireAuth, async (req, res) => {
  if (!checkCsrf(req)) return res.status(403).send('Forbidden');
  const topic = await getTopic(req.params.id);
  if (!topic) {
    const body = `<p data-testid="${SEL.notFound}">Topic not found</p>`;
    return sendPage(req, res, 'Topic not found', body, 404);
  }
  const following = await isFollowing(req.session.memberId, topic.id);
  if (following) {
    await db.query('DELETE FROM follows WHERE member_id = $1 AND topic_id = $2', [req.session.memberId, topic.id]);
  } else {
    await db.query('INSERT INTO follows (member_id, topic_id) VALUES ($1, $2)', [req.session.memberId, topic.id]);
  }
  res.redirect(`/topics/${encodeURIComponent(topic.id)}`);
});

/* ---------- 404 ---------- */

app.use((req, res) => {
  const body = `<p data-testid="${SEL.notFound}">Page not found</p>`;
  const headers = securityHeaders();
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  res.status(404).send(page('Page not found', body));
});

/* ---------- start ---------- */

const startServer = async () => {
  db = await openDb();
  app.listen(PORT, () => {
    console.log(`Discussion board listening on http://localhost:${PORT}`);
  });
};

startServer().catch((err) => {
  console.error('Failed to start:', err);
  process.exit(1);
});
