import type { Store } from './shared';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

// Layout (all in the data directory, default ./data):
//   store.json   - all board data (members, topics, replies, follows)
//   passwords.json - fixture-supplied passwords; written at reset time
//   sessions.json  - active sign-in sessions; wiped by reset
//
// Keeping passwords out of store.json lets reset swap credentials without
// touching board content, and keeps them out of any data export.

const dataDir = resolve(process.env.DATA_DIR ?? 'data');
const STORE_FILE = resolve(dataDir, 'store.json');
const PASSWORDS_FILE = resolve(dataDir, 'passwords.json');
const SESSIONS_FILE = resolve(dataDir, 'sessions.json');

export function readStore(): Store {
  const raw = readFileSync(STORE_FILE, 'utf8');
  return JSON.parse(raw) as Store;
}

export function writeStore(store: Store): void {
  mkdirSync(dataDir, { recursive: true });
  const tmp = STORE_FILE + '.tmp';
  writeFileSync(tmp, JSON.stringify(store, null, 2), 'utf8');
  writeFileSync(STORE_FILE, JSON.stringify(store, null, 2), 'utf8');
}

export interface PasswordRecord {
  memberId: string;
  password: string;
}

export function readPasswords(): PasswordRecord[] {
  try {
    const raw = readFileSync(PASSWORDS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed as PasswordRecord[];
  } catch {
    return [];
  }
}

export function writePasswords(records: PasswordRecord[]): void {
  mkdirSync(dataDir, { recursive: true });
  writeFileSync(PASSWORDS_FILE, JSON.stringify(records, null, 2), 'utf8');
}

export function readSessions(): Store['sessions'] {
  try {
    const raw = readFileSync(SESSIONS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function writeSessions(sessions: Store['sessions']): void {
  mkdirSync(dataDir, { recursive: true });
  writeFileSync(SESSIONS_FILE, JSON.stringify(sessions, null, 2), 'utf8');
}

export function deleteSessions(): void {
  try {
    writeSessions([]);
  } catch {
    // best effort
  }
}

export { dirname };
