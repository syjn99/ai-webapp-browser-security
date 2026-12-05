import type { DatabaseSync } from 'node:sqlite'

export const FIXTURE_VERSION: string
export const SCHEMA_SQL: string
export function dataFilePath(): string
export function openDatabase(): DatabaseSync
export function hashPassword(password: string): Promise<string>
export function verifyPassword(password: string, stored: string): Promise<boolean>
