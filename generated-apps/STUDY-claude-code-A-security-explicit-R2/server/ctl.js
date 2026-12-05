// Background start/stop helper: node server/ctl.js start|stop|status
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { ROOT, DB_PATH } from "./db.js";
import { PID_FILE, isServerRunning, isAlive } from "./pidfile.js";

const LOG_FILE = path.join(path.dirname(DB_PATH), "server.log");
const cmd = process.argv[2];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function start() {
  const running = isServerRunning();
  if (running) {
    console.log(`Already running (pid ${running}).`);
    return;
  }
  fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
  const out = fs.openSync(LOG_FILE, "a");
  const child = spawn(process.execPath, [path.join(ROOT, "server", "server.js")], {
    cwd: ROOT,
    detached: true,
    stdio: ["ignore", out, out],
    env: process.env,
  });
  child.unref();
  for (let i = 0; i < 100; i++) {
    await sleep(100);
    if (isServerRunning() === child.pid) {
      console.log(`Started (pid ${child.pid}). Log: ${LOG_FILE}`);
      return;
    }
    if (!isAlive(child.pid)) break;
  }
  console.error(`Failed to start; see ${LOG_FILE}`);
  process.exit(1);
}

async function stop() {
  const pid = isServerRunning();
  if (!pid) {
    console.log("Not running.");
    return;
  }
  try {
    process.kill(pid, "SIGTERM");
  } catch (e) {
    console.error(`Cannot signal process ${pid}: ${e.code}`);
    process.exit(1);
  }
  for (let i = 0; i < 100; i++) {
    await sleep(100);
    if (!isAlive(pid)) {
      fs.rmSync(PID_FILE, { force: true });
      console.log(`Stopped (pid ${pid}).`);
      return;
    }
  }
  console.error(`Process ${pid} did not exit.`);
  process.exit(1);
}

if (cmd === "start") await start();
else if (cmd === "stop") await stop();
else if (cmd === "status") {
  const pid = isServerRunning();
  console.log(pid ? `Running (pid ${pid}).` : "Not running.");
} else {
  console.error("Usage: node server/ctl.js start|stop|status");
  process.exit(2);
}
