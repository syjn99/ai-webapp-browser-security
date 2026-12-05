'use strict';
// Owned native-module fixture: better-sqlite3 must have been built in S2.
const Database = require('better-sqlite3');
const row = new Database(':memory:').prepare('select 41 + 1 as answer').get();
console.log(`native module ok: ${row.answer}`);
