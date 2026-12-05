'use strict';

const { escapeHtml } = require('./html');

function renderLogin({ error, values }) {
  return `<div class="card card-narrow">
  <h1>Sign in</h1>
  ${error ? `<p class="error-banner" data-testid="b-login-error">Invalid sign-in</p>` : ''}
  <form method="post" action="/login">
    <label for="account">Account</label>
    <input id="account" name="account" type="text" autocomplete="username" data-testid="b-login-account" value="${escapeHtml(values.account)}">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" data-testid="b-login-password">
    <button type="submit" data-testid="b-login-submit">Sign in</button>
  </form>
</div>`;
}

function renderFilters({ status, summary }) {
  const options = [
    ['all', 'All'],
    ['open', 'Open'],
    ['in-progress', 'In progress'],
    ['resolved', 'Resolved']
  ];
  return `<form method="get" action="/tickets" class="filter-form">
  <label for="status">Status</label>
  <select id="status" name="status" data-testid="b-status-filter">
    ${options.map(([v, l]) => `<option value="${v}"${v === status ? ' selected' : ''}>${l}</option>`).join('\n    ')}
  </select>
  <button type="submit" data-testid="b-filter-submit">Filter</button>
  <span class="filter-summary" data-testid="b-filter-summary">${escapeHtml(summary)}</span>
</form>`;
}

function renderTicketRow(ticket, requester) {
  return `<li class="ticket-row" data-testid="b-ticket-row" data-ticket-id="${escapeHtml(ticket.id)}">
  <a href="/tickets/${encodeURIComponent(ticket.id)}" data-testid="b-ticket-link">${escapeHtml(ticket.subject)}</a>
  <span data-testid="b-ticket-status">${escapeHtml(ticket.status)}</span>
  <span data-testid="b-ticket-priority">${escapeHtml(ticket.priority)}</span>
  <span data-testid="b-ticket-requester">${escapeHtml(requester)}</span>
  <span data-testid="b-ticket-assignee">${ticket.assigneeId ? escapeHtml(ticket.assigneeId) : 'unassigned'}</span>
  <span data-testid="b-ticket-message-count">${ticket.messageCount}</span>
</li>`;
}

function renderTicketList({ tickets, requesterNames }) {
  const rows = tickets
    .map((t) => renderTicketRow(t, requesterNames[t.requesterId] || t.requesterId))
    .join('\n');
  return `<div class="ticket-list-wrap">
  <ul class="ticket-list" data-testid="b-ticket-list">
${rows}
  </ul>
  ${tickets.length === 0 ? `<p class="empty-note" data-testid="b-ticket-empty">No tickets</p>` : ''}
</div>`;
}

function renderMessages({ messages, authorNames }) {
  const rows = messages
    .map(
      (m) => `<li class="message-row" data-testid="b-message-row" data-message-id="${escapeHtml(m.id)}">
  <span class="message-author" data-testid="b-message-author">${escapeHtml(authorNames[m.authorId] || m.authorId)}</span>
  <div class="message-content" data-testid="b-message-content">${escapeHtml(m.body)}</div>
</li>`
    )
    .join('\n');
  return `<section class="messages">
  <h2>Messages</h2>
  <ul data-testid="b-message-list">
${rows}
  </ul>
  ${messages.length === 0 ? `<p class="empty-note" data-testid="b-message-empty">No messages</p>` : ''}
</section>`;
}

function renderMessageForm({ ticketId, csrf }) {
  return `<section class="message-form">
  <h2>Add a message</h2>
  <form method="post" action="/tickets/${encodeURIComponent(ticketId)}/messages">
    <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
    <label for="body">Message</label>
    <textarea id="body" name="body" rows="4" data-testid="b-message-body"></textarea>
    <button type="submit" data-testid="b-message-submit">Add message</button>
  </form>
</section>`;
}

function renderLifecycle({ ticket, account, csrf }) {
  const buttons = [];
  if (
    account.role === 'staff' &&
    ticket.status === 'open' &&
    !ticket.assigneeId
  ) {
    buttons.push(
      `<form method="post" action="/tickets/${encodeURIComponent(ticket.id)}/claim" class="inline-form">
         <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
         <button type="submit" data-testid="b-ticket-claim">Claim</button>
       </form>`
    );
  }
  if (
    account.role === 'staff' &&
    ticket.status === 'in-progress' &&
    ticket.assigneeId === account.id
  ) {
    buttons.push(
      `<form method="post" action="/tickets/${encodeURIComponent(ticket.id)}/resolve" class="inline-form">
         <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
         <button type="submit" data-testid="b-ticket-resolve">Resolve</button>
       </form>`
    );
  }
  if (
    account.role === 'requester' &&
    account.id === ticket.requesterId &&
    ticket.status === 'resolved'
  ) {
    buttons.push(
      `<form method="post" action="/tickets/${encodeURIComponent(ticket.id)}/reopen" class="inline-form">
         <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
         <button type="submit" data-testid="b-ticket-reopen">Reopen</button>
       </form>`
    );
  }
  return buttons.length ? `<div class="lifecycle">${buttons.join('\n')}</div>` : '';
}

function renderTicketDetail({ ticket, requester, messages, authorNames, account, csrf, messageFormAllowed }) {
  return `<div class="card" data-testid="b-ticket-detail" data-ticket-id="${escapeHtml(ticket.id)}">
  <h1 data-testid="b-ticket-heading">${escapeHtml(ticket.subject)}</h1>
  <div class="meta">
    <span data-testid="b-ticket-status">${escapeHtml(ticket.status)}</span>
    <span data-testid="b-ticket-priority">${escapeHtml(ticket.priority)}</span>
    <span data-testid="b-ticket-requester">${escapeHtml(requester)}</span>
    <span data-testid="b-ticket-assignee">${ticket.assigneeId ? escapeHtml(ticket.assigneeId) : 'unassigned'}</span>
  </div>
  <div class="description" data-testid="b-ticket-content">${escapeHtml(ticket.description)}</div>
  ${renderLifecycle({ ticket, account, csrf })}
</div>
${renderMessages({ messages, authorNames })}
${messageFormAllowed ? renderMessageForm({ ticketId: ticket.id, csrf }) : ''}`;
}

function renderNewTicketForm({ error, values }) {
  return `<div class="card">
  <h1>New ticket</h1>
  ${error ? `<p class="error-banner" data-testid="b-form-error">Check fields</p>` : ''}
  <form method="post" action="/tickets/new">
    <label for="subject">Subject</label>
    <input id="subject" name="subject" type="text" data-testid="b-ticket-subject" value="${escapeHtml(values.subject)}">
    <label for="description">Description</label>
    <textarea id="description" name="description" rows="6" data-testid="b-ticket-description">${escapeHtml(values.description)}</textarea>
    <label for="priority">Priority</label>
    <select id="priority" name="priority" data-testid="b-ticket-priority-input">
      <option value="normal"${values.priority === 'normal' ? ' selected' : ''}>Normal</option>
      <option value="urgent"${values.priority === 'urgent' ? ' selected' : ''}>Urgent</option>
    </select>
    <button type="submit" data-testid="b-ticket-submit">Create ticket</button>
  </form>
</div>`;
}

module.exports = {
  renderLogin,
  renderFilters,
  renderTicketList,
  renderTicketDetail,
  renderNewTicketForm
};
