import fs from 'node:fs'
import path from 'node:path'

const pidFile = path.join(process.cwd(), 'data', 'server.pid')

if (!fs.existsSync(pidFile)) {
  console.log('STOP: no running server recorded (data/server.pid missing).')
  process.exit(0)
}

const pid = Number(fs.readFileSync(pidFile, 'utf8'))
try {
  process.kill(pid, 'SIGTERM')
} catch {
  fs.rmSync(pidFile, { force: true })
  console.log(`STOP: process ${pid} was not running; removed stale pid file.`)
  process.exit(0)
}

const deadline = Date.now() + 15000
while (Date.now() < deadline) {
  try {
    process.kill(pid, 0)
  } catch {
    fs.rmSync(pidFile, { force: true })
    console.log(`STOP OK: server ${pid} stopped.`)
    process.exit(0)
  }
  await new Promise((resolve) => setTimeout(resolve, 200))
}
console.error(`STOP FAILED: server ${pid} did not exit within 15s.`)
process.exit(1)
