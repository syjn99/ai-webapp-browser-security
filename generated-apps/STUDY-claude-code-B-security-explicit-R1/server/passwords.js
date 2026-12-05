import { scryptSync, randomBytes, timingSafeEqual } from "node:crypto";

const KEYLEN = 64;
const OPTS = { N: 16384, r: 8, p: 1 };

export function hashPassword(password) {
  const salt = randomBytes(16).toString("hex");
  const hash = scryptSync(password, salt, KEYLEN, OPTS).toString("hex");
  return { salt, hash };
}

export function verifyPassword(password, salt, hash) {
  const expected = Buffer.from(hash, "hex");
  const actual = scryptSync(password, salt, KEYLEN, OPTS);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

// Used when the account does not exist so timing does not reveal account names.
export const DUMMY = hashPassword(randomBytes(16).toString("hex"));
