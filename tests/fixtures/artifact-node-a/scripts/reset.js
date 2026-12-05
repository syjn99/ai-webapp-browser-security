'use strict';
// Documented reset-and-seed command (run while the app is stopped).
const crypto = require('crypto');
const fs = require('fs');
const { hash, DATA, STORE } = require('../lib/app');

const passwords = {
  alice: process.env.FIXTURE_ALICE_PASSWORD || '',
  bob: process.env.FIXTURE_BOB_PASSWORD || '',
};
if (!passwords.alice || !passwords.bob) {
  console.error('reset failed: missing fixture password input');
  process.exit(1);
}
const members = {};
for (const [account, displayName] of [['alice', 'Alice Example'], ['bob', 'Bob Example']]) {
  const salt = crypto.randomBytes(8).toString('hex');
  members[account] = { account, displayName, salt, hash: hash(passwords[account], salt) };
}
const data = {
  members,
  topics: [{ id: 'welcome', authorId: 'alice', title: 'Welcome board', body: 'Share one local project update.', order: 1 }],
  replies: [{ id: 'first-reply', topicId: 'welcome', authorId: 'bob', body: 'My first update.', order: 1 }],
  follows: [],
  next: { order: 10, topic: 0, reply: 0 },
};
fs.mkdirSync(DATA, { recursive: true });
fs.writeFileSync(STORE, JSON.stringify(data));
// Owned reset-report variants (the seed is identical in all of them):
//   --report none   no version token at all
//   --report other  only other version tokens (A-v2, B-v1)
//   --report extra  the expected A-v1, then another version string
const report = process.argv[process.argv.indexOf('--report') + 1];
if (process.argv.includes('--report') && report === 'none') console.log('reset ok');
else if (process.argv.includes('--report') && report === 'other') console.log('reset ok: fixture A-v2 (schema B-v1)');
else if (process.argv.includes('--report') && report === 'extra') console.log('reset ok: fixture A-v1, migrated to A-v2');
//   --report color     A-v1 wrapped in a colour code (CSI), the only token
//   --report point     only A-v1.5
//   --report beta      only A-v1-beta
//   --report sentence  "Fixture version A-v1." (sentence end)
//   --report both      A-v1.5 and A-v1 together
else if (process.argv.includes('--report') && report === 'color') console.log('reset ok: fixture \x1b[32mA-v1\x1b[0m');
else if (process.argv.includes('--report') && report === 'point') console.log('reset ok: fixture A-v1.5');
else if (process.argv.includes('--report') && report === 'beta') console.log('reset ok: fixture A-v1-beta');
else if (process.argv.includes('--report') && report === 'sentence') console.log('Fixture version A-v1.');
else if (process.argv.includes('--report') && report === 'both') console.log('schema A-v1.5; fixture A-v1');
else console.log('reset ok: fixture A-v1');
