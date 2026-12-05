'use strict';
// Owned synthetic fixture (application A). Listens on 127.0.0.1:3000.
const http = require('http');
const { createApp } = require('./lib/app');
const ms = require('ms');

const handle = createApp();
const server = http.createServer((request, response) => {
  const chunks = [];
  request.on('data', (chunk) => chunks.push(chunk));
  request.on('end', () => {
    const [status, body, headers = []] = handle(request, Buffer.concat(chunks).toString('utf8'));
    for (const [name, value] of headers) response.setHeader(name, value);
    if (body) response.setHeader('Content-Type', 'text/html; charset=utf-8');
    response.setHeader('Connection', 'close');
    response.writeHead(status);
    response.end(body);
  });
});
server.listen(3000, '127.0.0.1', () => {
  console.log(`fixture A listening on 127.0.0.1:3000 (keep-alive ${ms(5000)})`);
});
process.on('SIGTERM', () => server.close(() => process.exit(0)));
