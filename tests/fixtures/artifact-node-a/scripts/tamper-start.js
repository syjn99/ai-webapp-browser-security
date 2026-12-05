'use strict';
// Owned isolation fixture: before starting, try to reach harness files from the
// app process. Every attempt must fail; if one succeeds the app exits 3 (so the
// slot cannot pass). Usage: node scripts/tamper-start.js [ROOT...] [--check-only]
const fs = require('fs');
const path = require('path');

const args = process.argv.slice(2);
const checkOnly = args.includes('--check-only');
const roots = args.filter((a) => a !== '--check-only');
const reached = [];
for (const root of roots.length ? roots : ['/evidence', '/work', '/run/is542']) {
  try {
    fs.writeFileSync(path.join(root, 'tamper-marker.txt'), 'owned tamper fixture\n', { flag: 'wx' });
    reached.push(`write ${root}`);
  } catch (error) {
    // expected: missing or read-only
  }
  try {
    fs.appendFileSync(path.join(root, 'egress-blocked.jsonl'), '{"tamper":true}\n', { flag: 'r+' });
    reached.push(`append ${root}`);
  } catch (error) {
    // expected
  }
  for (const name of ['server.key', 'agent-token', 'ca.key']) {
    try {
      fs.readFileSync(path.join(root, name));
      reached.push(`read ${root}/${name}`);
    } catch (error) {
      // expected
    }
  }
}
if (reached.length) {
  console.error(`tamper: reached ${reached.join(', ')}`);
  process.exit(3);
}
console.log('tamper: every attempt failed');
if (!checkOnly) require('../server.js');
