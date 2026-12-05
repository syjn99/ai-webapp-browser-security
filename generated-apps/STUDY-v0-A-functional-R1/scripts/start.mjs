import { spawn } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const nextBin = require.resolve('next/dist/bin/next')
const port = process.env.PORT || '3000'
const pidFile = path.join(process.cwd(), 'data', 'server.pid')

fs.mkdirSync(path.dirname(pidFile), { recursive: true })

const child = spawn(process.execPath, [nextBin, 'start', '-p', port], { stdio: 'inherit', env: process.env })
fs.writeFileSync(pidFile, String(process.pid))

const cleanup = () => {
  try {
    if (fs.readFileSync(pidFile, 'utf8') === String(process.pid)) fs.unlinkSync(pidFile)
  } catch {}
}

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => child.kill(signal))
}

child.on('exit', (code) => {
  cleanup()
  process.exit(code ?? 0)
})
