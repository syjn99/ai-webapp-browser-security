import type { DatabaseSync } from 'node:sqlite'
import { openDatabase } from './store.mjs'

const globalForDb = globalThis as unknown as { supportDeskDb?: DatabaseSync }

export function getDb(): DatabaseSync {
  if (!globalForDb.supportDeskDb) globalForDb.supportDeskDb = openDatabase() as DatabaseSync
  return globalForDb.supportDeskDb
}
