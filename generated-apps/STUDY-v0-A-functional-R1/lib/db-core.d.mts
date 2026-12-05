import type { DatabaseSync } from 'node:sqlite'

export const FIXTURE_VERSION: string
export function resolveDbPath(): string
export function openDatabase(): DatabaseSync
export function hashPassword(password: string): string
export function verifyPassword(password: string, stored: string): boolean
