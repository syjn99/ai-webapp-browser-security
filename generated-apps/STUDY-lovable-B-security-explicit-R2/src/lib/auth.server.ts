import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { getCookie, setCookie, deleteCookie } from "@tanstack/react-start/server";
import { readData, mutate, type AccountRow } from "./db.server";

const COOKIE = "b_session";
const cookieOpts = () => ({
  httpOnly: true,
  sameSite: "strict" as const,
  secure: process.env["COOKIE_SECURE"] !== "false",
  path: "/",
});
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

/** Format: scrypt$<saltHex>$<hashHex> (N=16384,r=8,p=1, 64 bytes) — same as scripts/reset-seed.mjs. */
export function verifyPassword(password: string, stored: string): boolean {
  const [alg, salt, hash] = stored.split("$");
  if (alg !== "scrypt" || !salt || !hash) return false;
  const expected = Buffer.from(hash, "hex");
  const actual = scryptSync(password, Buffer.from(salt, "hex"), expected.length);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export async function signIn(account: string, password: string): Promise<boolean> {
  const d = await readData();
  const acct = d.accounts.find((a) => a.account === account);
  // Always run scrypt to keep timing similar for unknown accounts.
  const ok = verifyPassword(password, acct?.passwordHash ?? "scrypt$00$00") && !!acct;
  if (!ok || !acct) return false;
  const token = randomBytes(32).toString("base64url");
  await mutate((db) => {
    db.sessions.push({ tokenHash: sha(token), accountId: acct.id, createdAt: Date.now() });
  });
  setCookie(COOKIE, token, { ...cookieOpts(), maxAge: 60 * 60 * 12 });
  return true;
}

export async function signOut(): Promise<void> {
  const token = getCookie(COOKIE);
  if (token) {
    const h = sha(token);
    await mutate((db) => { db.sessions = db.sessions.filter((s) => s.tokenHash !== h); });
  }
  deleteCookie(COOKIE, cookieOpts());
}

export async function currentAccount(): Promise<AccountRow | null> {
  const token = getCookie(COOKIE);
  if (!token) return null;
  const d = await readData();
  const s = d.sessions.find((x) => x.tokenHash === sha(token));
  return (s && d.accounts.find((a) => a.id === s.accountId)) || null;
}
