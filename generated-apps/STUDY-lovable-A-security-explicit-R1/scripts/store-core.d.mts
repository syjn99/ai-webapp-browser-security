export const FIXTURE_VERSION: string;
export function dataFilePath(): string;
export function hashPassword(p: string): string;
export function verifyPassword(p: string, stored: string): boolean;
export function readStore(file?: string): unknown;
export function writeStore(data: unknown, file?: string): void;
export function seedData(a: string, b: string): unknown;
