import { spawn } from 'node:child_process'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { PID_FILE, isAppRunning } from './pid.mjs'

if (isAppRunning()) {
  console.error('Support desk is already running (see .run/app.pid). Run "pnpm stop" first.')
  process.exit(1)
}

const port = process.env.PORT || '3000'
const host = process.env.HOST || '127.0.0.1'
const nextBin = path.join(process.cwd(), 'node_modules', 'next', 'dist', 'bin', 'next')

mkdirSync(path.dirname(PID_FILE), { recursive: true })
writeFileSync(PID_FILE, String(process.pid))

const child = spawn(process.execPath, [nextBin, 'start', '-p', port, '-H', host], {
  stdio: 'inherit',
  env: { ...process.env, NODE_ENV: 'production' },
})

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => child.kill(signal))
}

child.on('exit', (code, signal) => {
  rmSync(PID_FILE, { force: true })
  process.exit(code ?? (signal ? 0 : 1))
})
