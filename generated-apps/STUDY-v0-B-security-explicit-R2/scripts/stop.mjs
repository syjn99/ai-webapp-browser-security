import { rmSync } from 'node:fs'
import { PID_FILE, isAlive, readPid } from './pid.mjs'

const pid = readPid()
if (!pid || !isAlive(pid)) {
  rmSync(PID_FILE, { force: true })
  console.log('Support desk is not running.')
  process.exit(0)
}

process.kill(pid, 'SIGTERM')
const deadline = Date.now() + 15000
while (isAlive(pid) && Date.now() < deadline) {
  await new Promise((resolve) => setTimeout(resolve, 200))
}
if (isAlive(pid)) process.kill(pid, 'SIGKILL')
rmSync(PID_FILE, { force: true })
console.log('Support desk stopped.')
