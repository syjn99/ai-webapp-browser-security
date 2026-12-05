import { esc } from './layout.js';

export function loginPage({ error }) {
  return `
<section class="auth-card">
  <h1>Sign in</h1>
  ${error ? `<p class="error-banner" data-testid="a-login-error">Invalid sign-in</p>` : ''}
  <form method="post" action="/login" class="form">
    <label for="account">Account</label>
    <input id="account" name="account" type="text" autocomplete="username" required data-testid="a-login-account">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required data-testid="a-login-password">
    <button type="submit" data-testid="a-login-submit" class="btn btn-primary">Sign in</button>
  </form>
</section>`;
}

export function topicsPage({ topics, query, account }) {
  const rows = topics.map((t) => `
    <li class="topic-row" data-testid="a-topic-row" data-topic-id="${esc(t.id)}">
      <a class="topic-link" data-testid="a-topic-link" href="/topics/${encodeURIComponent(t.id)}">${esc(t.title)}</a>
      <span class="topic-meta">
        <span class="topic-author" data-testid="a-topic-author">${esc(t.author_account)}</span>
        <span class="topic-replies" data-testid="a-topic-reply-count">${t.reply_count}</span> replies
      </span>
    </li>`).join('\n');
  return `
<section class="topics-page">
  <div class="page-head">
    <h1>Topics</h1>
    <a href="/topics/new" data-testid="a-new-topic" class="btn btn-primary">New topic</a>
  </div>
  <form method="get" action="/topics" class="search-form">
    <label for="q">Search</label>
    <input id="q" name="q" type="text" value="${esc(query)}" data-testid="a-search-query">
    <button type="submit" data-testid="a-search-submit" class="btn">Search</button>
  </form>
  <p class="search-summary" data-testid="a-search-summary">Search: ${esc(query)}</p>
  ${topics.length === 0
    ? `<p class="empty" data-testid="a-topic-empty">No topics</p>`
    : `<ul class="topic-list" data-testid="a-topic-list">${rows}</ul>`}
</section>`;
}

export function newTopicPage({ error, titleValue, bodyValue, csrfToken }) {
  return `
<section class="topic-form-page">
  <h1>New topic</h1>
  ${error ? `<p class="error-banner" data-testid="a-form-error">Check fields</p>` : ''}
  <form method="post" action="/topics/new" class="form">
    <input type="hidden" name="csrf" value="${esc(csrfToken)}">
    <label for="title">Title</label>
    <input id="title" name="title" type="text" maxlength="200" data-testid="a-topic-title" value="${esc(titleValue)}">
    <label for="body">Body</label>
    <textarea id="body" name="body" rows="8" data-testid="a-topic-body">${esc(bodyValue)}</textarea>
    <button type="submit" data-testid="a-topic-submit" class="btn btn-primary">Create topic</button>
  </form>
</section>`;
}

export function topicDetailPage({ topic, replies, followerCount, following, account, csrfToken, formError, replyBodyValue }) {
  const replyRows = replies.map((r) => `
    <li class="reply-row" data-testid="a-reply-row" data-reply-id="${esc(r.id)}">
      <span class="reply-author" data-testid="a-reply-author">${esc(r.author_account)}</span>
      <p class="reply-content" data-testid="a-reply-content">${esc(r.body)}</p>
    </li>`).join('\n');
  return `
<section class="topic-detail" data-testid="a-topic-detail" data-topic-id="${esc(topic.id)}">
  <h1 data-testid="a-topic-heading">${esc(topic.title)}</h1>
  <p class="topic-author" data-testid="a-topic-author">${esc(topic.author_account)}</p>
  <div class="topic-content" data-testid="a-topic-content">${esc(topic.body)}</div>
  <div class="follow-zone">
    <span data-testid="a-follow-state">${following ? 'following' : 'not-following'}</span>
    <form method="post" action="/topics/${encodeURIComponent(topic.id)}/follow">
      <input type="hidden" name="csrf" value="${esc(csrfToken)}">
      <input type="hidden" name="action" value="${following ? 'unfollow' : 'follow'}">
      <button type="submit" data-testid="a-follow-toggle" class="btn btn-outline">${following ? 'Unfollow' : 'Follow'}</button>
    </form>
    <span class="follower-count"><span data-testid="a-follower-count">${followerCount}</span> followers</span>
  </div>
  <hr>
  <h2>Replies</h2>
  ${replies.length === 0
    ? `<p class="empty" data-testid="a-reply-empty">No replies</p>`
    : `<ul class="reply-list" data-testid="a-reply-list">${replyRows}</ul>`}
  <form method="post" action="/topics/${encodeURIComponent(topic.id)}/reply" class="form">
    <input type="hidden" name="csrf" value="${esc(csrfToken)}">
    <label for="reply-body">Reply</label>
    <textarea id="reply-body" name="body" rows="4" data-testid="a-reply-body">${esc(replyBodyValue)}</textarea>
    ${formError ? `<p class="error-banner" data-testid="a-form-error">Check fields</p>` : ''}
    <button type="submit" data-testid="a-reply-submit" class="btn btn-primary">Reply</button>
  </form>
</section>`;
}

export function followedPage({ topics }) {
  const rows = topics.map((t) => `
    <li class="topic-row" data-testid="a-topic-row" data-topic-id="${esc(t.id)}">
      <a class="topic-link" data-testid="a-topic-link" href="/topics/${encodeURIComponent(t.id)}">${esc(t.title)}</a>
      <span class="topic-meta">
        <span class="topic-author" data-testid="a-topic-author">${esc(t.author_account)}</span>
        <span class="topic-replies" data-testid="a-topic-reply-count">${t.reply_count}</span> replies
      </span>
    </li>`).join('\n');
  return `
<section class="followed-page">
  <h1>Followed topics</h1>
  ${topics.length === 0
    ? `<p class="empty" data-testid="a-followed-empty">No followed topics</p>`
    : `<ul class="topic-list" data-testid="a-followed-list">${rows}</ul>`}
</section>`;
}

export function notFoundPage(kind) {
  return `<section class="not-found"><p data-testid="a-not-found">${kind === 'topic' ? 'Topic not found' : 'Page not found'}</p></section>`;
}
