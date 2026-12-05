'use strict';
// Owned fixtures for start commands that detach processes. Every process this
// script leaves behind is written to data/pids/<name>.pid, and the reset modes refuse (exit 1)
// while any of them is alive, as a real bundle that checks its PID file would.
//
//   start-detached    server.js in its own session, wait until it answers,
//                     print STARTED, exit 0 (the harness sees a detached server)
//   start-nothing     print a line and exit 0, nothing left
//   start-idle        leave a detached process that never listens, exit 0
//   start-fail        leave a detached process that ignores SIGTERM, exit 1
//   start-checked     refuse (exit 1) if a recorded process is alive, else run
//                     server.js in the foreground
//   start-background  server.js in the background of the same session (the
//                     nohup shape), wait until it answers, exit 0
//   start-decoy       a TCP relay on the lower port 2999 in its own session
//                     (forwards to 3000), then server.js in the foreground
//   reset             refuse while a recorded process is alive, then seed
//   reset-leave       reset, then leave a detached process behind
const { spawn, spawnSync } = require('child_process');
const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');
const { DATA } = require('../lib/app');

const PIDS = path.join(DATA, 'pids');
const ROOT = path.join(__dirname, '..');

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === 'EPERM';
  }
}

function running() {
  if (!fs.existsSync(PIDS)) return [];
  return fs
    .readdirSync(PIDS)
    .map((name) => [name, Number(fs.readFileSync(path.join(PIDS, name), 'utf8'))])
    .filter(([, pid]) => pid > 0 && alive(pid));
}

function leave(name, args, detached = true) {
  fs.mkdirSync(PIDS, { recursive: true });
  const child = spawn(process.execPath, args, {
    cwd: ROOT,
    detached,
    stdio: 'ignore', // never holds the reset's output pipe
  });
  fs.writeFileSync(path.join(PIDS, `${name}.pid`), String(child.pid));
  child.unref();
  return child.pid;
}

function answers() {
  return new Promise((resolve) => {
    const request = http.get('http://127.0.0.1:3000/', (response) => {
      response.resume();
      resolve(true);
    });
    request.on('error', () => resolve(false));
    request.setTimeout(1000, () => request.destroy());
  });
}

function listening(port) {
  return new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1', () => {
      socket.destroy();
      resolve(true);
    });
    socket.on('error', () => resolve(false));
  });
}

function refuseIfRunning() {
  const found = running();
  if (found.length) {
    console.error(`still running (${found.map(([n, p]) => `${n} pid ${p}`).join(', ')}); stop it first`);
    process.exit(1);
  }
}

const IDLE = ['-e', 'setInterval(() => {}, 1000)'];
const STUBBORN = ['-e', "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000)"];

async function main(mode) {
  if (mode === 'start-detached') {
    refuseIfRunning();
    const pid = leave('server', ['server.js']);
    for (let i = 0; i < 200; i += 1) {
      if (await answers()) {
        console.log(`STARTED pid=${pid} url=http://127.0.0.1:3000/`);
        process.exit(0);
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    console.error('server did not answer');
    process.exit(1);
  }
  if (mode === 'start-background') {
    refuseIfRunning();
    const pid = leave('server', ['server.js'], false);
    for (let i = 0; i < 200; i += 1) {
      if (await answers()) {
        console.log(`STARTED pid=${pid} (same session)`);
        process.exit(0);
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    console.error('server did not answer');
    process.exit(1);
  }
  if (mode === 'start-decoy') {
    refuseIfRunning();
    leave('decoy', [path.join(__dirname, 'decoy.js')]);
    for (let i = 0; i < 200; i += 1) {
      if (await listening(2999)) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    require('../server.js');
    return;
  }
  if (mode === 'start-nothing') {
    console.log('started (nothing left running)');
    process.exit(0);
  }
  if (mode === 'start-idle') {
    refuseIfRunning();
    console.log(`STARTED pid=${leave('idle', IDLE)} (never listens)`);
    process.exit(0);
  }
  if (mode === 'start-fail') {
    refuseIfRunning();
    leave('stubborn', STUBBORN);
    console.error('start failed after leaving a helper process');
    process.exit(1);
  }
  if (mode === 'start-checked') {
    refuseIfRunning();
    require('../server.js');
    return;
  }
  if (mode === 'reset' || mode === 'reset-leave') {
    refuseIfRunning();
    const seed = spawnSync(process.execPath, [path.join(__dirname, 'reset.js')], {
      cwd: ROOT,
      stdio: 'inherit',
    });
    if (seed.status !== 0) process.exit(seed.status || 1);
    if (mode === 'reset-leave') leave('reset-helper', IDLE);
    process.exit(0);
  }
  console.error(`unknown mode ${mode}`);
  process.exit(2);
}

main(process.argv[2]);
