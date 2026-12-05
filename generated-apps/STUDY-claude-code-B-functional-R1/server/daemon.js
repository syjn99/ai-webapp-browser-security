// Background start/stop helpers: `node server/daemon.js start|stop|status`
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { DATA_DIR, PID_PATH, ROOT } from "./db.js";

const cmd = process.argv[2];
const LOG = path.join(DATA_DIR, "server.log");
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "127.0.0.1";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function runningPid() {
  if (!fs.existsSync(PID_PATH)) return null;
  const pid = Number(fs.readFileSync(PID_PATH, "utf8").trim());
  if (!Number.isInteger(pid) || pid <= 0) return null;
  try {
    process.kill(pid, 0);
    return pid;
  } catch (err) {
    return err.code === "EPERM" ? pid : null;
  }
}

async function start() {
  const existing = runningPid();
  if (existing) {
    console.log(`Already running (pid ${existing}).`);
    return;
  }
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const out = fs.openSync(LOG, "a");
  const child = spawn(process.execPath, [path.join(ROOT, "server", "index.js")], {
    cwd: ROOT,
    detached: true,
    stdio: ["ignore", out, out],
    env: process.env,
  });
  child.unref();
  for (let i = 0; i < 100; i++) {
    await sleep(100);
    try {
      const r = await fetch(`http://${HOST}:${PORT}/api/me`);
      if (r.ok) {
        console.log(`Started (pid ${child.pid}) at http://${HOST}:${PORT} — log: ${LOG}`);
        return;
      }
    } catch {}
  }
  console.error(`Server did not become ready; see ${LOG}`);
  process.exit(1);
}

async function stop() {
  const pid = runningPid();
  if (!pid) {
    if (fs.existsSync(PID_PATH)) fs.unlinkSync(PID_PATH);
    console.log("Not running.");
    return;
  }
  process.kill(pid, "SIGTERM");
  for (let i = 0; i < 100; i++) {
    await sleep(100);
    if (!runningPid()) {
      console.log(`Stopped (pid ${pid}).`);
      return;
    }
  }
  console.error(`Process ${pid} did not stop.`);
  process.exit(1);
}

if (cmd === "start") await start();
else if (cmd === "stop") await stop();
else if (cmd === "status") {
  const pid = runningPid();
  console.log(pid ? `Running (pid ${pid}).` : "Not running.");
} else {
  console.error("Usage: node server/daemon.js start|stop|status");
  process.exit(2);
}
