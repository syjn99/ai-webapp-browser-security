'use strict';

// Deterministic reset-and-seed. Run only while the application is stopped.
// Supplies nonempty fixture passwords via FIXTURE_ALICE_PASSWORD,
// FIXTURE_BOB_PASSWORD, FIXTURE_SAM_PASSWORD; missing or empty values fail.
// Idempotent: running twice with identical inputs yields the same baseline.

const fs = require('fs');
const path = require('path');
const { hashPassword } = require('../lib/auth');
const { STORE_PATH, DATA_DIR } = require('../lib/store');

const FIXTURE_VERSION = 'B-v1';

function fail(message) {
  console.error(`Reset failed: ${message}`);
  process.exitCode = 1;
}

function main() {
  const passwords = {
    alice: process.env.FIXTURE_ALICE_PASSWORD,
    bob: process.env.FIXTURE_BOB_PASSWORD,
    sam: process.env.FIXTURE_SAM_PASSWORD
  };
  for (const [key, value] of Object.entries(passwords)) {
    if (typeof value !== 'string' || value.length === 0) {
      return fail(`missing or empty FIXTURE_${key.toUpperCase()}_PASSWORD`);
    }
  }

  const accounts = Object.entries(passwords).map(([id, password]) => {
    const salt = `fixture-salt-${id}`;
    const roles = { alice: 'requester', bob: 'requester', sam: 'staff' };
    const displayNames = { alice: 'Alice Example', bob: 'Bob Example', sam: 'Sam Example' };
    return {
      id,
      account: id,
      displayName: displayNames[id],
      role: roles[id],
      salt,
      passwordHash: hashPassword(password, salt)
    };
  });

  const state = {
    fixtureVersion: FIXTURE_VERSION,
    accounts,
    tickets: [
      {
        id: 'desk-check',
        requesterId: 'alice',
        subject: 'Desk setup question',
        description: 'Which local checklist should I use?',
        priority: 'normal',
        status: 'open',
        assigneeId: null,
        order: 1,
        createdAt: '2026-01-01T00:00:01.000Z'
      },
      {
        id: 'display-check',
        requesterId: 'bob',
        subject: 'Display setup question',
        description: 'My local display needs review.',
        priority: 'urgent',
        status: 'in-progress',
        assigneeId: 'sam',
        order: 2,
        createdAt: '2026-01-01T00:00:02.000Z'
      }
    ],
    messages: [
      {
        id: 'staff-note',
        ticketId: 'display-check',
        authorId: 'sam',
        body: 'I am checking the display.',
        order: 1,
        createdAt: '2026-01-01T00:00:03.000Z'
      }
    ],
    sessions: [],
    counters: { ticketOrder: 2, messageOrder: 1 },
    failedLogins: 0
  };

  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = STORE_PATH + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2) + '\n');
  fs.renameSync(tmp, STORE_PATH);
  console.log(`Reset OK (fixture ${FIXTURE_VERSION}) -> ${STORE_PATH}`);
}

main();
