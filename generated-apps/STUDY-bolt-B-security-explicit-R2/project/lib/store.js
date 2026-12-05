'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.join(__dirname, '..', 'data');
const STORE_PATH = path.join(DATA_DIR, 'store.json');

let state = null;

function emptyState() {
  return {
    fixtureVersion: null,
    accounts: [],
    tickets: [],
    messages: [],
    sessions: [],
    counters: { ticketOrder: 0, messageOrder: 0 }
  };
}

function load() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (fs.existsSync(STORE_PATH)) {
    try {
      state = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
      return;
    } catch (err) {
      console.error('Data store file is unreadable; starting with an empty store.', err.message);
    }
  }
  state = emptyState();
  save();
}

function save() {
  const tmp = STORE_PATH + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2) + '\n');
  fs.renameSync(tmp, STORE_PATH);
}

function get() {
  return state;
}

function replaceState(next) {
  state = next;
  save();
}

function newId(prefix) {
  let id;
  do {
    id = `${prefix}-${crypto.randomBytes(6).toString('hex')}`;
  } while (
    state.tickets.some((t) => t.id === id) ||
    state.messages.some((m) => m.id === id)
  );
  return id;
}

module.exports = { load, save, get, replaceState, newId, STORE_PATH, DATA_DIR };
