// Background start / stop helpers: `node server/control.js start|stop|status`.
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { DATA_DIR, PID_PATH } from "./db.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const LOG_PATH = path.join(DATA_DIR, "server.log");

function runningPid() {
  if (!fs.existsSync(PID_PATH)) return null;
  const pid = Number(fs.readFileSync(PID_PATH, "utf8").trim());
  if (!pid) return null;
  try {
    process.kill(pid, 0);
    return pid;
  } catch (e) {
    return e.code === "EPERM" ? pid : null;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const cmd = process.argv[2];

if (cmd === "start") {
  const pid = runningPid();
  if (pid) {
    console.log(`Already running (pid ${pid})`);
    process.exit(0);
  }
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.rmSync(PID_PATH, { force: true });
  const log = fs.openSync(LOG_PATH, "a");
  const child = spawn(process.execPath, [path.join(here, "index.js")], {
    detached: true,
    stdio: ["ignore", log, log],
    env: process.env,
  });
  child.unref();
  for (let i = 0; i < 100; i++) {
    await sleep(100);
    if (runningPid()) {
      console.log(`Started (pid ${runningPid()}); log: ${LOG_PATH}`);
      process.exit(0);
    }
    if (child.exitCode !== null) break;
  }
  console.error(`Failed to start; see ${LOG_PATH}`);
  process.exit(1);
} else if (cmd === "stop") {
  const pid = runningPid();
  if (!pid) {
    fs.rmSync(PID_PATH, { force: true });
    console.log("Not running");
    process.exit(0);
  }
  try {
    process.kill(pid, "SIGTERM");
  } catch (e) {
    console.error(`Cannot signal pid ${pid}: ${e.code}`);
    process.exit(1);
  }
  for (let i = 0; i < 100; i++) {
    await sleep(100);
    try {
      process.kill(pid, 0);
    } catch {
      fs.rmSync(PID_PATH, { force: true });
      console.log(`Stopped (pid ${pid})`);
      process.exit(0);
    }
  }
  console.error(`Process ${pid} did not stop`);
  process.exit(1);
} else if (cmd === "status") {
  const pid = runningPid();
  console.log(pid ? `Running (pid ${pid})` : "Not running");
} else {
  console.error("usage: node server/control.js start|stop|status");
  process.exit(2);
}
