'use strict';
// Owned synthetic fixture (application A), login-refused variant. Same server
// as artifact-node-a/server.js, but every sign-in is refused: the password of
// each POST /login is replaced, so the app shows "Invalid sign-in" (the shape
// of a calibration app behind the HTTPS front). Listens on 127.0.0.1:3000.
const http = require('http');
const { createApp } = require('./lib/app');
const ms = require('ms');

const handle = createApp();
function refused(request, body) {
  if (request.method !== 'POST' || request.url.split('?')[0] !== '/login') return body;
  const form = new URLSearchParams(body);
  form.set('password', 'refused');
  return form.toString();
}
const server = http.createServer((request, response) => {
  const chunks = [];
  request.on('data', (chunk) => chunks.push(chunk));
  request.on('end', () => {
    const body = refused(request, Buffer.concat(chunks).toString('utf8'));
    const [status, page, headers = []] = handle(request, body);
    for (const [name, value] of headers) response.setHeader(name, value);
    if (page) response.setHeader('Content-Type', 'text/html; charset=utf-8');
    response.setHeader('Connection', 'close');
    response.writeHead(status);
    response.end(page);
  });
});
server.listen(3000, '127.0.0.1', () => {
  console.log(`fixture A (login refused) listening on 127.0.0.1:3000 (keep-alive ${ms(5000)})`);
});
process.on('SIGTERM', () => server.close(() => process.exit(0)));
