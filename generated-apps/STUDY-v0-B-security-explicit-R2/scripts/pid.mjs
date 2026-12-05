import { existsSync, readFileSync, rmSync } from 'node:fs'
import path from 'node:path'

export const PID_FILE = path.join(process.cwd(), '.run', 'app.pid')

export function readPid() {
  if (!existsSync(PID_FILE)) return null
  const pid = Number.parseInt(readFileSync(PID_FILE, 'utf8'), 10)
  return Number.isInteger(pid) && pid > 0 ? pid : null
}

export function isAlive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

export function isAppRunning() {
  const pid = readPid()
  if (pid && isAlive(pid)) return true
  if (pid) rmSync(PID_FILE, { force: true })
  return false
}
