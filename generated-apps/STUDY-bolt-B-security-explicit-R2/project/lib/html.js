'use strict';

// All user-controlled content is escaped before it enters an HTML template;
// no value is ever interpolated into markup, attribute, or script context raw.
function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function page(title, body, extraHead) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} - Local Desk</title>
<link rel="stylesheet" href="/assets/styles.css">
</head>
<body>
<header class="site-header">
  <span class="brand">Local Desk</span>
</header>
<main class="site-main">
${body}
</main>
</body>
</html>`;
}

module.exports = { escapeHtml, page };
