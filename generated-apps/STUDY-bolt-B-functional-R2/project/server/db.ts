import { PGlite } from '@electric-sql/pglite';

export const DATA_DIR = process.env.DATA_DIR || './pgdata';

let instance: PGlite | null = null;

export async function getDb(): Promise<PGlite> {
  if (!instance) {
    instance = new PGlite(DATA_DIR);
    await instance.exec(`
      CREATE TABLE IF NOT EXISTS accounts (
        id TEXT PRIMARY KEY,
        account TEXT NOT NULL UNIQUE,
        "displayName" TEXT NOT NULL,
        role TEXT NOT NULL,
        password TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS tickets (
        id TEXT PRIMARY KEY,
        "requesterId" TEXT NOT NULL REFERENCES accounts(id),
        subject TEXT NOT NULL,
        description TEXT NOT NULL,
        priority TEXT NOT NULL,
        status TEXT NOT NULL,
        "assigneeId" TEXT REFERENCES accounts(id),
        "creationOrder" BIGINT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        "ticketId" TEXT NOT NULL REFERENCES tickets(id),
        "authorId" TEXT NOT NULL REFERENCES accounts(id),
        body TEXT NOT NULL,
        "creationOrder" BIGINT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        "accountId" TEXT NOT NULL REFERENCES accounts(id),
        "createdAt" TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);
  }
  return instance;
}

export async function closeDb(): Promise<PGlite | null> {
  const inst = instance;
  instance = null;
  return inst;
}
