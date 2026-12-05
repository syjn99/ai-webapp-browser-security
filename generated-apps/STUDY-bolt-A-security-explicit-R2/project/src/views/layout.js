export function esc(s) {
  return String(s)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function layout({ title, account, body, banner }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<link rel="stylesheet" href="/assets/styles.css">
</head>
<body>
<header class="site-header">
  <nav class="nav" aria-label="Main">
    <a class="brand" href="/topics">Discussion Board</a>
    ${
      account
        ? `<a href="/topics" data-testid="a-nav-topics" class="nav-link">Topics</a>
           <a href="/followed" data-testid="a-nav-followed" class="nav-link">Followed</a>`
        : ''
    }
  </nav>
  ${
    account
      ? `<div class="account-zone">
           <span class="account-badge">Signed in as <span data-testid="a-current-account">${esc(account)}</span></span>
           <form method="post" action="/logout">
             <input type="hidden" name="csrf" value="${esc(banner.csrfToken)}">
             <button type="submit" data-testid="a-logout" class="btn btn-outline">Sign out</button>
           </form>
         </div>`
      : ''
  }
</header>
<main class="container">
${body}
</main>
</body>
</html>`;
}
