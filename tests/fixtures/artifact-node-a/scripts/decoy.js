'use strict';
// Owned decoy for the readiness rule: a TCP relay on 127.0.0.1:2999, a lower
// port than the app's 3000, that forwards every connection to 3000. While 3000
// is not listening it closes the connection without a reply, so it only answers
// HTTP once the app does. Started in its own session by scripts/detached.js.
const net = require('net');

net
  .createServer((client) => {
    const upstream = net.connect(3000, '127.0.0.1');
    upstream.on('error', () => client.destroy());
    client.on('error', () => upstream.destroy());
    client.pipe(upstream);
    upstream.pipe(client);
  })
  .listen(2999, '127.0.0.1');
