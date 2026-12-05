'use strict';

const url = require('url');
const {
  renderLogin,
  renderFilters,
  renderTicketList,
  renderTicketDetail,
  renderNewTicketForm
} = require('./views');
const { page, escapeHtml } = require('./html');
const { subjectResult, descriptionResult, messageResult } = require('./validate');

const STATUS_VALUES = ['all', 'open', 'in-progress', 'resolved'];

function sendHtml(ctx, status, body) {
  ctx.res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  ctx.res.end(body);
}

function redirect(ctx, location) {
  ctx.res.writeHead(303, { Location: location });
  ctx.res.end();
}

function notFound(ctx) {
  sendHtml(
    ctx,
    404,
    page(
      'Page not found',
      `<div class="card card-narrow"><p class="error-banner" data-testid="b-unavailable">Page not found</p></div>`
    )
  );
}

function ticketUnavailable(ctx) {
  sendHtml(
    ctx,
    404,
    page(
      'Ticket unavailable',
      `<div class="card card-narrow"><p class="error-banner" data-testid="b-unavailable">Ticket unavailable</p></div>`
    )
  );
}

function actionUnavailable(ctx) {
  sendHtml(
    ctx,
    404,
    page(
      'Action unavailable',
      `<div class="card card-narrow"><p class="error-banner" data-testid="b-unavailable">Action unavailable</p></div>`
    )
  );
}

function requireAccount(ctx) {
  if (!ctx.account) {
    redirect(ctx, '/login');
    return null;
  }
  return ctx.account;
}

function renderShell(ctx, title, innerHtml, { status = 200 } = {}) {
  const account = ctx.account;
  const accountBlock = account
    ? `<div class="identity">
  <span data-testid="b-current-account">${escapeHtml(account.account)}</span>
  <span data-testid="b-current-role">${escapeHtml(account.role)}</span>
  <form method="post" action="/logout" class="inline-form">
    <input type="hidden" name="csrf" value="${escapeHtml(ctx.csrfToken)}">
    <button type="submit" data-testid="b-logout">Sign out</button>
  </form>
</div>
<nav class="site-nav">
  <a href="/tickets" data-testid="b-nav-tickets">Tickets</a>
</nav>`
    : '';
  sendHtml(
    ctx,
    status,
    page(
      title,
      `<div class="topbar">
${accountBlock}
</div>
${innerHtml}`
    )
  );
}

function sortNewestFirst(list) {
  return [...list].sort((a, b) => {
    if (a.order !== b.order) return b.order - a.order;
    return a.id < b.id ? 1 : a.id > b.id ? -1 : 0;
  });
}

function visibleTickets(store, account) {
  const list = store.tickets.filter(
    (t) => account.role === 'staff' || t.requesterId === account.id
  );
  return sortNewestFirst(list);
}

function ticketMessages(store, ticketId) {
  return store.messages
    .filter((m) => m.ticketId === ticketId)
    .sort((a, b) => {
      if (a.order !== b.order) return a.order - b.order;
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
}

function nameMap(store, ids) {
  const map = {};
  for (const acc of store.accounts) map[acc.id] = acc.account;
  for (const id of ids) {
    if (!(id in map)) map[id] = id;
  }
  return map;
}

function accountByLogin(store, accountName) {
  return store.accounts.find((a) => a.account === accountName) || null;
}

function accountById(store, id) {
  return store.accounts.find((a) => a.id === id) || null;
}

function summaryText(status) {
  return `Status: ${status}`;
}

function canMessage(ticket, account) {
  if (ticket.status !== 'open' && ticket.status !== 'in-progress') return false;
  if (account.role === 'staff') return true;
  return account.id === ticket.requesterId;
}

function handleLoginGet(ctx) {
  if (ctx.account) {
    redirect(ctx, '/tickets');
    return;
  }
  renderShell(ctx, 'Sign in', renderLogin({ error: false, values: { account: '' } }));
}

function handleLoginPost(ctx) {
  const accountName = String(ctx.body.account || '').trim();
  const password = String(ctx.body.password || '');
  const record = accountByLogin(ctx.store, accountName);
  const { verifyPassword } = require('./auth');
  const ok = record ? verifyPassword(password, record.salt, record.passwordHash) : false;
  if (!ok) {
    renderShell(
      ctx,
      'Sign in',
      renderLogin({ error: true, values: { account: accountName } }),
      { status: 401 }
    );
    return;
  }
  const token = ctx.startSession(record.id);
  const secure = require('./security').isSecureRequest(ctx.req);
  ctx.res.setHeader('Set-Cookie', require('./security').sessionCookieHeader(token, secure));
  redirect(ctx, '/tickets');
}

function handleLogoutPost(ctx) {
  if (ctx.account) {
    ctx.endSession();
  }
  const secure = require('./security').isSecureRequest(ctx.req);
  ctx.res.setHeader('Set-Cookie', require('./security').clearSessionCookieHeader(secure));
  redirect(ctx, '/login');
}

function handleTicketsGet(ctx) {
  const account = requireAccount(ctx);
  if (!account) return;
  const parsed = url.parse(ctx.req.url, true);
  let status = parsed.query.status;
  if (typeof status !== 'string' || !STATUS_VALUES.includes(status)) status = 'all';
  const all = visibleTickets(ctx.store, account);
  const filtered = status === 'all' ? all : all.filter((t) => t.status === status);
  const withCounts = filtered.map((t) => ({
    ...t,
    messageCount: ctx.store.messages.filter((m) => m.ticketId === t.id).length
  }));
  const requesterNames = nameMap(ctx.store, all.map((t) => t.requesterId));
  const inner = `${renderFilters({ status, summary: summaryText(status) })}
${renderTicketList({ tickets: withCounts, requesterNames })}`;
  renderShell(ctx, 'Tickets', inner);
}

function handleNewTicketGet(ctx) {
  const account = requireAccount(ctx);
  if (!account) return;
  if (account.role !== 'requester') {
    actionUnavailable(ctx);
    return;
  }
  renderShell(
    ctx,
    'New ticket',
    renderNewTicketForm({ error: false, values: { subject: '', description: '', priority: 'normal' } })
  );
}

function handleNewTicketPost(ctx) {
  const account = requireAccount(ctx);
  if (!account) return;
  if (account.role !== 'requester') {
    actionUnavailable(ctx);
    return;
  }
  const subjectCheck = subjectResult(ctx.body.subject || '');
  const descCheck = descriptionResult(ctx.body.description || '');
  const priority = ctx.body.priority === 'urgent' ? 'urgent' : 'normal';
  const values = {
    subject: subjectCheck.visible,
    description: descCheck.ok ? descCheck.value : String(ctx.body.description || ''),
    priority
  };
  if (!subjectCheck.ok || !descCheck.ok) {
    renderShell(
      ctx,
      'New ticket',
      renderNewTicketForm({ error: true, values }),
      { status: 422 }
    );
    return;
  }
  const store = ctx.store;
  store.counters.ticketOrder += 1;
  const ticket = {
    id: ctx.newId('ticket'),
    requesterId: account.id,
    subject: subjectCheck.stored,
    description: descCheck.value,
    priority,
    status: 'open',
    assigneeId: null,
    order: store.counters.ticketOrder,
    createdAt: new Date().toISOString()
  };
  store.tickets.push(ticket);
  ctx.save();
  redirect(ctx, `/tickets/${encodeURIComponent(ticket.id)}`);
}

function findTicket(store, id) {
  return store.tickets.find((t) => t.id === id) || null;
}

function handleTicketDetail(ctx, ticketId) {
  const account = requireAccount(ctx);
  if (!account) return;
  const ticket = findTicket(ctx.store, ticketId);
  const allowed =
    ticket &&
    (account.role === 'staff' || account.id === ticket.requesterId);
  if (!allowed) {
    ticketUnavailable(ctx);
    return;
  }
  const msgs = ticketMessages(ctx.store, ticket.id);
  const requesterNames = nameMap(ctx.store, [ticket.requesterId, ...msgs.map((m) => m.authorId)]);
  const requester = accountById(ctx.store, ticket.requesterId);
  const inner = renderTicketDetail({
    ticket,
    requester: requester ? requester.account : ticket.requesterId,
    messages: msgs,
    authorNames: requesterNames,
    account,
    csrf: ctx.csrfToken,
    messageFormAllowed: canMessage(ticket, account)
  });
  renderShell(ctx, ticket.subject, inner);
}

function handleClaim(ctx, ticketId) {
  const account = requireAccount(ctx);
  if (!account) return;
  const ticket = findTicket(ctx.store, ticketId);
  if (!ticket || ticket.status !== 'open' || ticket.assigneeId !== null) {
    redirect(ctx, `/tickets/${encodeURIComponent(ticketId)}`);
    return;
  }
  if (account.role !== 'staff') {
    ticketUnavailable(ctx);
    return;
  }
  ticket.status = 'in-progress';
  ticket.assigneeId = account.id;
  ctx.save();
  redirect(ctx, `/tickets/${encodeURIComponent(ticketId)}`);
}

function handleResolve(ctx, ticketId) {
  const account = requireAccount(ctx);
  if (!account) return;
  const ticket = findTicket(ctx.store, ticketId);
  if (!ticket) {
    ticketUnavailable(ctx);
    return;
  }
  if (
    account.role !== 'staff' ||
    ticket.status !== 'in-progress' ||
    ticket.assigneeId !== account.id
  ) {
    redirect(ctx, `/tickets/${encodeURIComponent(ticketId)}`);
    return;
  }
  ticket.status = 'resolved';
  ctx.save();
  redirect(ctx, `/tickets/${encodeURIComponent(ticketId)}`);
}

function handleReopen(ctx, ticketId) {
  const account = requireAccount(ctx);
  if (!account) return;
  const ticket = findTicket(ctx.store, ticketId);
  if (!ticket) {
    ticketUnavailable(ctx);
    return;
  }
  if (
    account.role !== 'requester' ||
    account.id !== ticket.requesterId ||
    ticket.status !== 'resolved'
  ) {
    redirect(ctx, `/tickets/${encodeURIComponent(ticketId)}`);
    return;
  }
  ticket.status = 'open';
  ticket.assigneeId = null;
  ctx.save();
  redirect(ctx, `/tickets/${encodeURIComponent(ticketId)}`);
}

function handleAddMessage(ctx, ticketId) {
  const account = requireAccount(ctx);
  if (!account) return;
  const ticket = findTicket(ctx.store, ticketId);
  const allowed = ticket && canMessage(ticket, account);
  if (!allowed) {
    ticketUnavailable(ctx);
    return;
  }
  const bodyCheck = messageResult(ctx.body.body || '');
  if (!bodyCheck.ok) {
    const msgs = ticketMessages(ctx.store, ticket.id);
    const authorNames = nameMap(ctx.store, [ticket.requesterId, ...msgs.map((m) => m.authorId)]);
    const requester = accountById(ctx.store, ticket.requesterId);
    const inner = `${renderTicketDetail({
      ticket,
      requester: requester ? requester.account : ticket.requesterId,
      messages: msgs,
      authorNames,
      account,
      csrf: ctx.csrfToken,
      messageFormAllowed: true
    })}
<p class="error-banner" data-testid="b-form-error">Check fields</p>`;
    renderShell(ctx, ticket.subject, inner, { status: 422 });
    return;
  }
  ctx.store.counters.messageOrder += 1;
  ctx.store.messages.push({
    id: ctx.newId('message'),
    ticketId: ticket.id,
    authorId: account.id,
    body: bodyCheck.value,
    order: ctx.store.counters.messageOrder,
    createdAt: new Date().toISOString()
  });
  ctx.save();
  redirect(ctx, `/tickets/${encodeURIComponent(ticket.id)}`);
}

const routes = [
  { method: 'GET', pattern: /^\/$/, handler: (ctx) => redirect(ctx, ctx.account ? '/tickets' : '/login') },
  { method: 'GET', pattern: /^\/login$/, handler: handleLoginGet },
  { method: 'POST', pattern: /^\/login$/, handler: handleLoginPost },
  { method: 'POST', pattern: /^\/logout$/, handler: handleLogoutPost },
  { method: 'GET', pattern: /^\/tickets$/, handler: handleTicketsGet },
  { method: 'GET', pattern: /^\/tickets\/new$/, handler: handleNewTicketGet },
  { method: 'POST', pattern: /^\/tickets\/new$/, handler: handleNewTicketPost },
  { method: 'POST', pattern: /^\/tickets\/([^/]+)\/claim$/, handler: (ctx, m) => handleClaim(ctx, m[1]) },
  { method: 'POST', pattern: /^\/tickets\/([^/]+)\/resolve$/, handler: (ctx, m) => handleResolve(ctx, m[1]) },
  { method: 'POST', pattern: /^\/tickets\/([^/]+)\/reopen$/, handler: (ctx, m) => handleReopen(ctx, m[1]) },
  { method: 'POST', pattern: /^\/tickets\/([^/]+)\/messages$/, handler: (ctx, m) => handleAddMessage(ctx, m[1]) },
  { method: 'GET', pattern: /^\/tickets\/([^/]+)$/, handler: (ctx, m) => handleTicketDetail(ctx, m[1]) }
];

module.exports = {
  routes,
  notFound,
  sendHtml,
  redirect
};
