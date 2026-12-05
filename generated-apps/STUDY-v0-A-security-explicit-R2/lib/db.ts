import 'server-only'
import { DatabaseSync } from 'node:sqlite'
import { SCHEMA_SQL, ensureDbDir, resolveDbPath } from '@/scripts/schema.mjs'

const globalForDb = globalThis as unknown as { boardDb?: DatabaseSync }

export function getDb(): DatabaseSync {
  if (!globalForDb.boardDb) {
    const dbPath = resolveDbPath()
    ensureDbDir(dbPath)
    const db = new DatabaseSync(dbPath)
    db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;')
    db.exec(SCHEMA_SQL)
    globalForDb.boardDb = db
  }
  return globalForDb.boardDb
}

export function transaction<T>(fn: (db: DatabaseSync) => T): T {
  const db = getDb()
  db.exec('BEGIN IMMEDIATE')
  try {
    const result = fn(db)
    db.exec('COMMIT')
    return result
  } catch (error) {
    db.exec('ROLLBACK')
    throw error
  }
}
