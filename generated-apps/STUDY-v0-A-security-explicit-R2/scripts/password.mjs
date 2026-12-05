import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto'

const KEY_LENGTH = 64
const COST = 16384

export function hashPassword(password) {
  const salt = randomBytes(16).toString('hex')
  const hash = scryptSync(password, salt, KEY_LENGTH, { N: COST }).toString('hex')
  return `scrypt$${COST}$${salt}$${hash}`
}

const DUMMY_HASH = hashPassword(randomBytes(16).toString('hex'))

export function verifyPassword(password, stored) {
  const [scheme, cost, salt, hash] = (stored ?? DUMMY_HASH).split('$')
  if (scheme !== 'scrypt' || !salt || !hash) return false
  const expected = Buffer.from(hash, 'hex')
  const actual = scryptSync(password, salt, expected.length, { N: Number(cost) })
  return timingSafeEqual(expected, actual) && stored !== undefined && stored !== null
}
