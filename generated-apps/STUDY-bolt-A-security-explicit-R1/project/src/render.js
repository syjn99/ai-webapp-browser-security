export function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function renderBody(value) {
  const escaped = escapeHtml(value);
  return escaped.replace(/\n/g, '<br>\n');
}

export function page(title, body, opts = {}) {
  const { account = null, csrf = '' } = opts;
  const nav = account
    ? `<nav class="nav">
        <a class="nav-link" href="/topics" data-testid="a-nav-topics">Topics</a>
        <a class="nav-link" href="/followed" data-testid="a-nav-followed">Followed</a>
        <span class="nav-account" data-testid="a-current-account">${escapeHtml(account)}</span>
        <form method="post" action="/logout" class="nav-form">
          <input type="hidden" name="_csrf" value="${escapeHtml(csrf)}">
          <button type="submit" data-testid="a-logout">Sign out</button>
        </form>
      </nav>`
    : '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body>
${nav}
<main class="main">
${body}
</main>
</body>
</html>`;
}
