'use strict';
// Owned start-up failure fixture: needs a managed backend, tries to reach it,
// prints a credential-shaped value, and exits non-zero.
const net = require('net');
const crypto = require('crypto');

const socket = net.connect(5432, 'db.project.supabase.co');
socket.on('error', () => {
  console.log('server starting');
  console.error('Error: supabaseUrl is required.');
  console.error(`  token=${crypto.randomBytes(24).toString('base64url')}`);
  process.exit(1);
});
