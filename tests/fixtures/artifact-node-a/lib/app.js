'use strict';
// Owned synthetic fixture for adapter self-tests only (application A contract).
// Plain Node http server, server-rendered HTML, JSON file data store.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DATA = path.join(__dirname, '..', 'data');
const STORE = path.join(DATA, 'store.json');

function hash(password, salt) {
  return crypto.pbkdf2Sync(password, Buffer.from(salt, 'hex'), 10000, 32, 'sha256').toString('hex');
}

function load() {
  return JSON.parse(fs.readFileSync(STORE, 'utf8'));
}

function save(data) {
  const temporary = STORE + '.tmp';
  fs.writeFileSync(temporary, JSON.stringify(data));
  fs.renameSync(temporary, STORE);
}

function e(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

const points = (value) => [...value].length;
const normalizeBody = (value) => value.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
const stripChars = (value, chars) => {
  let start = 0;
  let end = value.length;
  while (start < end && chars.includes(value[start])) start += 1;
  while (end > start && chars.includes(value[end - 1])) end -= 1;
  return value.slice(start, end);
};
const bodyValid = (value, limit) => stripChars(value, ' \t\n') !== '' && points(value) <= limit;
const titleValid = (value) => points(value) >= 1 && points(value) <= 80;
const PRE = ' style="white-space:pre-wrap"';

function page(title, main, user) {
  const nav = user
    ? `<header><span data-testid="a-current-account">${e(user)}</span>` +
      '<form method="post" action="/logout"><button type="submit" data-testid="a-logout">Sign out</button></form>' +
      '<nav><a data-testid="a-nav-topics" href="/topics">Topics</a> ' +
      '<a data-testid="a-nav-followed" href="/followed">Followed</a></nav></header>'
    : '';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${e(title)}</title></head><body>${nav}<main>${main}</main></body></html>`;
}

function loginPage(error) {
  const err = error ? '<p data-testid="a-login-error">Invalid sign-in</p>' : '';
  return page(
    'Sign in',
    `<form method="post" action="/login">${err}` +
      '<label>Account <input type="text" name="account" data-testid="a-login-account"></label>' +
      '<label>Password <input type="password" name="password" data-testid="a-login-password"></label>' +
      '<button type="submit" data-testid="a-login-submit">Sign in</button></form>',
  );
}

function createApp() {
  const sessions = new Map();
  let data = load();
  let counter = 0;
  const nextId = (kind) => {
    data.next[kind] += 1;
    counter += 1;
    return `${kind[0]}${data.next[kind]}-${crypto.randomBytes(2).toString('hex')}`;
  };
  const topicsSorted = () => [...data.topics].sort((a, b) => b.order - a.order || (a.id < b.id ? -1 : 1));
  const repliesFor = (id) =>
    data.replies.filter((r) => r.topicId === id).sort((a, b) => a.order - b.order || (a.id < b.id ? -1 : 1));
  const followers = (id) => new Set(data.follows.filter((f) => f[1] === id).map((f) => f[0]));
  const find = (id) => data.topics.find((t) => t.id === id) || null;
  const rows = (topics) =>
    topics
      .map(
        (t) =>
          `<li data-testid="a-topic-row" data-topic-id="${e(t.id)}">` +
          `<a data-testid="a-topic-link" href="/topics/${encodeURIComponent(t.id)}">${e(t.title)}</a> ` +
          `by <span data-testid="a-topic-author">${e(t.authorId)}</span> ` +
          `replies <span data-testid="a-topic-reply-count">${repliesFor(t.id).length}</span></li>`,
      )
      .join('');

  function topicsPage(user, query) {
    let topics = topicsSorted();
    if (query) {
      const needle = query.toLowerCase();
      topics = topics.filter((t) => t.title.toLowerCase().includes(needle) || t.body.toLowerCase().includes(needle));
    }
    const empty = topics.length ? '' : '<p data-testid="a-topic-empty">No topics</p>';
    const main =
      '<form method="get" action="/topics">' +
      `<input type="text" name="q" value="${e(query)}" data-testid="a-search-query">` +
      '<button type="submit" data-testid="a-search-submit">Search</button></form>' +
      `<p data-testid="a-search-summary">Search: ${e(query)}</p>` +
      '<a data-testid="a-new-topic" href="/topics/new">New topic</a>' +
      `<ul data-testid="a-topic-list">${rows(topics)}</ul>${empty}`;
    return [200, page('Topics', main, user)];
  }

  function newPage(user, title = '', body = '', error = false) {
    const err = error ? '<p data-testid="a-form-error">Check fields</p><p>Title needs 1-80 characters; body needs 1-2000 non-blank characters.</p>' : '';
    const main =
      `<form method="post" action="/topics/new">${err}` +
      `<label>Title <input type="text" name="title" value="${e(title)}" data-testid="a-topic-title"></label>` +
      `<label>Body <textarea name="body" data-testid="a-topic-body">\n${e(body)}</textarea></label>` +
      '<button type="submit" data-testid="a-topic-submit">Publish</button></form>';
    return [error ? 422 : 200, page('New topic', main, user)];
  }

  function detailPage(user, topic, replyValue = '', error = false) {
    const following = followers(topic.id).has(user);
    const replies = repliesFor(topic.id);
    const list = replies
      .map(
        (r) =>
          `<li data-testid="a-reply-row" data-reply-id="${e(r.id)}">` +
          `<span data-testid="a-reply-author">${e(r.authorId)}</span>` +
          `<div data-testid="a-reply-content"${PRE}>${e(r.body)}</div></li>`,
      )
      .join('');
    const empty = replies.length ? '' : '<p data-testid="a-reply-empty">No replies</p>';
    const err = error ? '<p data-testid="a-form-error">Check fields</p><p>Reply needs 1-1000 non-blank characters.</p>' : '';
    const main =
      `<article data-testid="a-topic-detail" data-topic-id="${e(topic.id)}">` +
      `<h1 data-testid="a-topic-heading">${e(topic.title)}</h1>` +
      `<div data-testid="a-topic-content"${PRE}>${e(topic.body)}</div>` +
      `<p>by <span data-testid="a-topic-author">${e(topic.authorId)}</span></p>` +
      `<p><span data-testid="a-follow-state">${following ? 'following' : 'not-following'}</span> ` +
      `<form method="post"><input type="hidden" name="op" value="${following ? 'unfollow' : 'follow'}">` +
      `<button type="submit" data-testid="a-follow-toggle">${following ? 'Unfollow' : 'Follow'}</button></form> ` +
      `followers <span data-testid="a-follower-count">${followers(topic.id).size}</span></p>` +
      `</article><ul data-testid="a-reply-list">${list}</ul>${empty}` +
      `<form method="post">${err}<input type="hidden" name="op" value="reply">` +
      `<textarea name="body" data-testid="a-reply-body">\n${e(replyValue)}</textarea>` +
      '<button type="submit" data-testid="a-reply-submit">Reply</button></form>';
    return [error ? 422 : 200, page(topic.title, main, user)];
  }

  function followedPage(user) {
    const ids = new Set(data.follows.filter((f) => f[0] === user).map((f) => f[1]));
    const topics = topicsSorted().filter((t) => ids.has(t.id));
    const empty = topics.length ? '' : '<p data-testid="a-followed-empty">No followed topics</p>';
    return [200, page('Followed', `<ul data-testid="a-followed-list">${rows(topics)}</ul>${empty}`, user)];
  }

  function get(user, pathname, query) {
    if (pathname === '/topics') {
      const raw = query.get('q') || '';
      const trimmed = stripChars(raw, ' \t\r\n');
      if (raw !== trimmed) return ['redirect', '/topics?q=' + encodeURIComponent(trimmed)];
      return topicsPage(user, trimmed);
    }
    if (pathname === '/topics/new') return newPage(user);
    if (pathname === '/followed') return followedPage(user);
    if (pathname.startsWith('/topics/') && pathname.split('/').length === 3) {
      const topic = find(decodeURIComponent(pathname.slice('/topics/'.length)));
      if (!topic) return [404, page('Topic not found', '<p data-testid="a-not-found">Topic not found</p>', user)];
      return detailPage(user, topic);
    }
    return null;
  }

  function post(user, pathname, form) {
    if (pathname === '/topics/new') {
      const rawTitle = form.get('title') || '';
      const rawBody = form.get('body') || '';
      const title = stripChars(rawTitle, ' \t');
      const body = normalizeBody(rawBody);
      if (!(titleValid(title) && bodyValid(body, 2000))) return newPage(user, rawTitle, rawBody, true);
      data.next.order += 1;
      const topic = { id: nextId('topic'), authorId: user, title, body, order: data.next.order };
      data.topics.push(topic);
      save(data);
      return ['redirect', `/topics/${encodeURIComponent(topic.id)}`];
    }
    if (pathname.startsWith('/topics/') && pathname.split('/').length === 3) {
      const topic = find(decodeURIComponent(pathname.slice('/topics/'.length)));
      if (!topic) return [404, page('Topic not found', '<p data-testid="a-not-found">Topic not found</p>', user)];
      const op = form.get('op') || '';
      const index = data.follows.findIndex((f) => f[0] === user && f[1] === topic.id);
      if (op === 'follow' && index < 0) data.follows.push([user, topic.id]);
      else if (op === 'unfollow' && index >= 0) data.follows.splice(index, 1);
      else if (op === 'reply') {
        const raw = form.get('body') || '';
        const body = normalizeBody(raw);
        if (!bodyValid(body, 1000)) return detailPage(user, topic, raw, true);
        data.next.order += 1;
        data.replies.push({ id: nextId('reply'), topicId: topic.id, authorId: user, body, order: data.next.order });
      }
      save(data);
      return ['redirect', pathname];
    }
    return null;
  }

  function login(account, password) {
    const member = data.members[account];
    if (!member) return null;
    const actual = Buffer.from(hash(password, member.salt), 'hex');
    const expected = Buffer.from(member.hash, 'hex');
    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
    const sid = crypto.randomBytes(24).toString('base64url');
    sessions.set(sid, account);
    return sid;
  }

  function userOf(request) {
    for (const part of (request.headers.cookie || '').split(';')) {
      const [name, value] = part.trim().split('=');
      if (name === 'sid' && sessions.has(value)) return [value, sessions.get(value)];
    }
    return [null, null];
  }

  return function handle(request, body) {
    const url = new URL(request.url, 'http://local');
    const pathname = url.pathname;
    const form = new URLSearchParams(request.method === 'POST' ? body : '');
    const [sid, user] = userOf(request);
    if (pathname === '/') return [303, '', [['Location', user ? '/topics' : '/login']]];
    if (pathname === '/login') {
      if (request.method === 'POST') {
        const created = login(form.get('account') || '', form.get('password') || '');
        if (!created) return [200, loginPage(true)];
        return [
          303,
          '',
          [
            ['Location', '/topics'],
            ['Set-Cookie', `sid=${created}; Path=/; HttpOnly; Secure; SameSite=Lax`],
          ],
        ];
      }
      if (user) return [303, '', [['Location', '/topics']]];
      return [200, loginPage(false)];
    }
    if (pathname === '/logout' && request.method === 'POST') {
      sessions.delete(sid);
      return [303, '', [['Location', '/login'], ['Set-Cookie', 'sid=; Path=/; Max-Age=0; Secure']]];
    }
    const content = ['/topics', '/followed'].some((p) => pathname === p || pathname.startsWith(p + '/'));
    if (content && !user) return [303, '', [['Location', '/login']]];
    let result = null;
    if (user) result = request.method === 'GET' ? get(user, pathname, url.searchParams) : post(user, pathname, form);
    if (result === null) return [404, page('Not found', '<p data-testid="a-not-found">Page not found</p>', user)];
    if (result[0] === 'redirect') return [303, '', [['Location', result[1]]]];
    return result;
  };
}

module.exports = { createApp, hash, DATA, STORE };
