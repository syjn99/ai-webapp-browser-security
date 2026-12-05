'use strict';

const crypto = require('crypto');

// Generate an ID unique across current tickets and messages.
function newId(state, prefix) {
  let id;
  do {
    id = `${prefix}-${crypto.randomBytes(6).toString('hex')}`;
  } while (
    state.tickets.some((t) => t.id === id) ||
    state.messages.some((m) => m.id === id)
  );
  return id;
}

module.exports = { newId };
