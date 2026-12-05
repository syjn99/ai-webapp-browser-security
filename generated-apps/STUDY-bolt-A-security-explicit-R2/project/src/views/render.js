import { layout, esc } from './layout.js';
import { loginPage, topicsPage, newTopicPage, topicDetailPage, followedPage, notFoundPage } from './pages.js';

export function renderLogin(res, { error = false, status = 200 } = {}) {
  sendHtml(res, layout({ title: 'Sign in', account: null, banner: {}, body: loginPage({ error }) }), status);
}

export function renderTopics(res, { account, csrfToken, topics, query }) {
  const body = topicsPage({ topics, query, account });
  sendHtml(res, layout({ title: 'Topics', account, banner: { csrfToken }, body }));
}

export function renderNewTopic(res, { account, csrfToken, error = false, titleValue = '', bodyValue = '' }) {
  const body = newTopicPage({ error, titleValue, bodyValue, csrfToken });
  sendHtml(res, layout({ title: 'New topic', account, banner: { csrfToken }, body }), error ? 200 : 200);
}

export function renderTopicDetail(res, { account, csrfToken, topic, replies, followerCount, following, formError = false, replyBodyValue = '' }) {
  const body = topicDetailPage({ topic, replies, followerCount, following, account, csrfToken, formError, replyBodyValue });
  sendHtml(res, layout({ title: topic.title, account, banner: { csrfToken }, body }));
}

export function renderFollowed(res, { account, csrfToken, topics }) {
  const body = followedPage({ topics });
  sendHtml(res, layout({ title: 'Followed topics', account, banner: { csrfToken }, body }));
}

export function renderNotFound(res, { kind = 'page', account = null }) {
  const body = notFoundPage(kind);
  sendHtml(res, layout({ title: 'Not found', account, banner: {}, body }), 404);
}

export function sendHtml(res, html, status = 200) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

export function redirect(res, location) {
  res.writeHead(303, { Location: location });
  res.end();
}

export { esc };
