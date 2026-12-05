export function esc(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function layout({ title, body, content }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} | Bolt Support Desk</title>
<style>
:root { --ink:#0f172a; --muted:#64748b; --line:#e2e8f0; --paper:#f6f8fa; --card:#ffffff; --accent:#0b5fff; --accent-ink:#ffffff; --ok:#047857; --warn:#b45309; --chip:#eef2f7; }
* { box-sizing: border-box; }
body { margin:0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: var(--ink); background: var(--paper); line-height:1.5; }
header { background: var(--card); border-bottom: 1px solid var(--line); }
.bar { max-width: 960px; margin:0 auto; padding: 14px 20px; display:flex; align-items:center; gap:16px; flex-wrap:wrap; }
.brand { font-weight:700; letter-spacing:-0.01em; }
.brand span { color: var(--accent); }
.spacer { flex:1; }
.who { color: var(--muted); font-size: 0.9rem; }
.who b { color: var(--ink); }
main { max-width: 960px; margin:0 auto; padding: 28px 20px 60px; }
.card { background: var(--card); border:1px solid var(--line); border-radius:12px; padding:24px; }
h1 { font-size:1.5rem; line-height:1.2; margin:0 0 4px; }
h2 { font-size:1.1rem; margin:26px 0 10px; }
.muted { color: var(--muted); }
a { color: var(--accent); }
nav a { text-decoration:none; font-weight:600; }
.btn { display:inline-block; border:1px solid var(--accent); background:var(--accent); color:var(--accent-ink); border-radius:8px; padding:8px 14px; font-weight:600; cursor:pointer; font-size:0.95rem; text-decoration:none; }
.btn:hover { filter: brightness(0.95); }
.btn.secondary { background:var(--card); color:var(--accent); }
.btn.subtle { background:var(--chip); border-color:var(--line); color:var(--ink); }
label { display:block; font-weight:600; margin:14px 0 4px; font-size:0.92rem; }
input[type=text], input[type=password], textarea, select { width:100%; padding:9px 11px; border:1px solid #cbd5e1; border-radius:8px; font:inherit; background:#fff; color:var(--ink); }
textarea { min-height:120px; resize:vertical; }
.field-error { color:#b42318; font-size:0.85rem; margin-top:4px; }
.form-error { background:#fef3f2; border:1px solid #fda29b; color:#b42318; border-radius:8px; padding:10px 14px; margin:14px 0; font-weight:600; }
.error-page { text-align:center; padding:70px 20px; }
.error-page h1 { font-size:1.6rem; }
.chip { display:inline-block; background:var(--chip); border:1px solid var(--line); border-radius:999px; padding:2px 10px; font-size:0.85rem; color:#334155; }
.chip.priority-urgent { background:#fff4e5; border-color:#f8c471; color:var(--warn); }
.chip.status-open { background:#e8f4fd; border-color:#a8d4f5; color:#0b5fff; }
.chip.status-in-progress { background:#fff8e1; border-color:#f5d98a; color:var(--warn); }
.chip.status-resolved { background:#e7f6ef; border-color:#a7ddc4; color:var(--ok); }
table { width:100%; border-collapse:collapse; }
th { text-align:left; font-size:0.8rem; text-transform:uppercase; letter-spacing:0.04em; color:var(--muted); padding:8px 10px; border-bottom:1px solid var(--line); }
td { padding:12px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
tr:last-child td { border-bottom:none; }
.subject-cell a { font-weight:600; text-decoration:none; }
.subject-cell a:hover { text-decoration:underline; }
.detail-meta { display:flex; gap:8px; flex-wrap:wrap; margin:10px 0 4px; }
.meta-line { color:var(--muted); font-size:0.9rem; margin-top:8px; }
.actions { display:flex; gap:10px; margin:18px 0; flex-wrap:wrap; }
.message { border:1px solid var(--line); border-radius:10px; padding:12px 16px; margin-bottom:12px; background:#fff; }
.message .meta { font-size:0.85rem; color:var(--muted); margin-bottom:6px; }
.message .meta b { color:var(--ink); }
.message pre { margin:0; white-space:pre-wrap; word-break:break-word; font:inherit; }
.desc { white-space:pre-wrap; word-break:break-word; background:#fff; border:1px solid var(--line); border-radius:10px; padding:14px 16px; margin-top:12px; }
.toolbar { display:flex; align-items:center; gap:10px; margin:18px 0; flex-wrap:wrap; }
.empty { padding:28px; text-align:center; color:var(--muted); border:1px dashed var(--line); border-radius:10px; background:#fff; }
section { margin-top:26px; }
</style>
</head>
<body>
<header><div class="bar">
  <div class="brand">Bolt <span>Support Desk</span></div>
${content.headExtras || ''}
  <div class="spacer"></div>
${content.bar || ''}
</div></header>
<main>
${body}
</main>
</body>
</html>`;
}

const csrfField = (csrf) => `<input type="hidden" name="_csrf" value="${esc(csrf)}">`;

function signedInBar(user, csrf) {
  return `<nav><a href="/tickets" data-testid="b-nav-tickets">Tickets</a></nav>
  <div class="who">Signed in as <b data-testid="b-current-account">${esc(user.account)}</b> · <span data-testid="b-current-role">${esc(user.role)}</span></div>
  <form method="post" action="/logout">${csrfField(csrf)}<button class="btn subtle" data-testid="b-logout" type="submit">Sign out</button></form>`;
}

function fieldRow({ id, name, label, value = '', type = 'text', textarea = false, error, testid, attrs = '' }) {
  const control = textarea
    ? `<textarea id="${id}" name="${esc(name)}" data-testid="${testid}"${attrs}>${esc(value)}</textarea>`
    : `<input id="${id}" type="${type}" name="${esc(name)}" value="${esc(value)}" data-testid="${testid}"${attrs}>`;
  return `<label for="${id}">${esc(label)}</label>${control}${error ? `<div class="field-error">${esc(error)}</div>` : ''}`;
}

export function loginPage({ error, values, csrf }) {
  const body = `<div class="card" style="max-width:460px;margin:40px auto;">
    <h1>Sign in</h1>
    <p class="muted">Use your support desk account.</p>
    ${error ? '<div class="form-error" data-testid="b-login-error">Invalid sign-in</div>' : ''}
    <form method="post" action="/login">
      ${fieldRow({ id: 'login-account', name: 'account', label: 'Account', value: values.account ?? '', testid: 'b-login-account', attrs: ' autocomplete="username"' })}
      ${fieldRow({ id: 'login-password', name: 'password', label: 'Password', type: 'password', testid: 'b-login-password', attrs: ' autocomplete="current-password"' })}
      <p><button class="btn" data-testid="b-login-submit" type="submit">Sign in</button></p>
    </form>
  </div>`;
  return layout({ title: 'Sign in', body, content: { bar: '' }, csrf });
}

export function ticketsPage({ user, tickets, filter, csrf }) {
  const options = [
    ['all', 'All'], ['open', 'Open'], ['in-progress', 'In progress'], ['resolved', 'Resolved'],
  ].map(([v, l]) => `<option value="${v}"${v === filter ? ' selected' : ''}>${l}</option>`).join('');

  const rows = tickets.map((t) => `<tr data-testid="b-ticket-row" data-ticket-id="${esc(t.id)}">
      <td class="subject-cell"><a href="/tickets/${esc(t.id)}" data-testid="b-ticket-link">${esc(t.subject)}</a></td>
      <td><span class="chip status-${esc(t.status)}" data-testid="b-ticket-status">${esc(t.status)}</span></td>
      <td><span class="chip priority-${esc(t.priority)}" data-testid="b-ticket-priority">${esc(t.priority)}</span></td>
      <td data-testid="b-ticket-requester">${esc(t.requester_account)}</td>
      <td data-testid="b-ticket-assignee">${t.assignee_account ? esc(t.assignee_account) : 'unassigned'}</td>
      <td data-testid="b-ticket-message-count">${t.message_count}</td>
    </tr>`).join('');

  const body = `<h1>Tickets</h1>
  <div class="toolbar">
    <form method="get" action="/tickets" data-testid="b-filter-form">
      <label class="sr-only" for="status">Status</label>
      <select id="status" name="status" data-testid="b-status-filter">${options}</select>
      <button class="btn secondary" data-testid="b-filter-submit" type="submit">Filter</button>
    </form>
    <div data-testid="b-filter-summary">Status: ${esc(filter)}</div>
    ${user.role === 'requester' ? '<a class="btn" data-testid="b-new-ticket" href="/tickets/new">New ticket</a>' : ''}
  </div>
  <section>
  ${tickets.length ? `<table><thead><tr><th>Subject</th><th>Status</th><th>Priority</th><th>Requester</th><th>Assignee</th><th>Messages</th></tr></thead>
  <tbody data-testid="b-ticket-list">${rows}</tbody></table>`
    : `<div class="empty" data-testid="b-ticket-empty">No tickets</div>`}
  </section>`;
  return layout({ title: 'Tickets', body, content: { bar: signedInBar(user, csrf) } });
}

export function newTicketPage({ user, values, errors, formError, csrf }) {
  const body = `<h1>New ticket</h1>
  ${formError ? '<div class="form-error" data-testid="b-form-error">Check fields</div>' : ''}
  <div class="card" style="max-width:640px;">
  <form method="post" action="/tickets/new">
    ${csrfField(csrf)}
    ${fieldRow({ id: 't-subject', name: 'subject', label: 'Subject', value: values.subject ?? '', testid: 'b-ticket-subject' })}
    ${fieldRow({ id: 't-description', name: 'description', label: 'Description', textarea: true, value: values.description ?? '', error: errors.description, testid: 'b-ticket-description' })}
    <label for="t-priority">Priority</label>
    <select id="t-priority" name="priority" data-testid="b-ticket-priority-input">
      <option value="normal"${values.priority === 'urgent' ? '' : ' selected'}>Normal</option>
      <option value="urgent"${values.priority === 'urgent' ? ' selected' : ''}>Urgent</option>
    </select>
    ${errors.priority ? `<div class="field-error">${esc(errors.priority)}</div>` : ''}
    <p><button class="btn" data-testid="b-ticket-submit" type="submit">Create ticket</button></p>
  </form>
  </div>`;
  return layout({ title: 'New ticket', body, content: { bar: signedInBar(user, csrf) } });
}

export function ticketDetailPage({ user, ticket, messages, formError, messageValues, messageError, csrf }) {
  const isRequester = ticket.requester_id === user.id;
  const isStaff = user.role === 'staff';
  const canMessage = ticket.status === 'open' || ticket.status === 'in-progress';

  const actions = [];
  const actionForm = (action, testid, label) =>
    `<form method="post" action="/tickets/${encodeURIComponent(ticket.id)}/actions/${action}">${csrfField(csrf)}<button class="btn" data-testid="${testid}" type="submit">${label}</button></form>`;
  if (isStaff && ticket.status === 'open' && !ticket.assignee_id) {
    actions.push(actionForm('claim', 'b-ticket-claim', 'Claim'));
  }
  if (isStaff && ticket.status === 'in-progress' && ticket.assignee_id === user.id) {
    actions.push(actionForm('resolve', 'b-ticket-resolve', 'Resolve'));
  }
  if (isRequester && ticket.status === 'resolved') {
    actions.push(actionForm('reopen', 'b-ticket-reopen', 'Reopen'));
  }

  const rows = messages.map((m) => `<div class="message" data-testid="b-message-row" data-message-id="${esc(m.id)}">
      <div class="meta"><b data-testid="b-message-author">${esc(m.author_account)}</b></div>
      <pre data-testid="b-message-content">${esc(m.body)}</pre>
    </div>`).join('');

  const body = `<p><a href="/tickets">&larr; All tickets</a></p>
  <div class="card" data-testid="b-ticket-detail" data-ticket-id="${esc(ticket.id)}">
    <h1 data-testid="b-ticket-heading">${esc(ticket.subject)}</h1>
    <div class="detail-meta">
      <span class="chip status-${esc(ticket.status)}" data-testid="b-ticket-status">${esc(ticket.status)}</span>
      <span class="chip priority-${esc(ticket.priority)}" data-testid="b-ticket-priority">${esc(ticket.priority)}</span>
    </div>
    <div class="meta-line">Requester <b data-testid="b-ticket-requester">${esc(ticket.requester_account)}</b> · Assignee <b data-testid="b-ticket-assignee">${ticket.assignee_account ? esc(ticket.assignee_account) : 'unassigned'}</b></div>
    <h2>Description</h2>
    <div class="desc" data-testid="b-ticket-content">${esc(ticket.description)}</div>
    ${actions.length ? `<div class="actions">${actions.join('')}</div>` : ''}
  </div>
  <section>
    <h2>Messages</h2>
    <div data-testid="b-message-list">${messages.length ? rows : ''}</div>
    ${messages.length ? '' : '<div class="empty" data-testid="b-message-empty">No messages</div>'}
    ${canMessage ? `<h2>Add a message</h2>
    ${formError ? '<div class="form-error" data-testid="b-form-error">Check fields</div>' : ''}
    <form method="post" action="/tickets/${encodeURIComponent(ticket.id)}/messages">
      ${csrfField(csrf)}
      ${fieldRow({ id: 'm-body', name: 'body', label: 'Message', textarea: true, value: messageValues.body ?? '', error: messageError, testid: 'b-message-body' })}
      <p><button class="btn" data-testid="b-message-submit" type="submit">Send message</button></p>
    </form>` : ''}
  </section>`;
  return layout({ title: ticket.subject, body, content: { bar: signedInBar(user, csrf) } });
}

export function unavailablePage({ user, kind, csrf = '' }) {
  const messages = {
    ticket: ['Ticket unavailable', 'This ticket does not exist or you do not have access to it.'],
    action: ['Action unavailable', 'This action or page is not available for your account.'],
    notfound: ['Page not found', 'The page you requested does not exist.'],
  };
  const [title, detail] = messages[kind] || messages.notfound;
  const testid = { ticket: 'b-unavailable', action: 'b-unavailable', notfound: 'b-unavailable' }[kind];
  const body = `<div class="error-page" data-testid="${testid}">
    <h1>${esc(title)}</h1>
    <p class="muted">${esc(detail)}</p>
    <p><a href="/tickets">Back to tickets</a></p>
  </div>`;
  return layout({ title, body, content: { bar: csrf ? signedInBar(user, csrf) : '' } });
}
