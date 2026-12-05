#!/usr/bin/env node
// Start/stop the local production server built by `npm run build:local`.
// Data lives in data/board.json (or BOARD_DATA_FILE) and survives stop/start.
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const pidFile = path.join(root, "data", "server.pid");
const entry = path.join(root, ".output", "server", "index.mjs");
const cmd = process.argv[2];

function running(pid) {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

if (cmd === "start") {
  if (!fs.existsSync(entry)) { console.error("Build first: npm run build:local"); process.exit(1); }
  if (fs.existsSync(pidFile) && running(Number(fs.readFileSync(pidFile, "utf8")))) {
    console.error("Already running"); process.exit(1);
  }
  fs.mkdirSync(path.dirname(pidFile), { recursive: true });
  const log = fs.openSync(path.join(root, "data", "server.log"), "a");
  const child = spawn(process.execPath, [entry], {
    detached: true,
    stdio: ["ignore", log, log],
    env: { PORT: "3000", HOST: "127.0.0.1", ...process.env, NODE_ENV: "production" },
  });
  fs.writeFileSync(pidFile, String(child.pid));
  child.unref();
  console.log(`Started pid ${child.pid} on http://${process.env.HOST ?? "127.0.0.1"}:${process.env.PORT ?? "3000"}`);
} else if (cmd === "stop") {
  if (!fs.existsSync(pidFile)) { console.log("Not running"); process.exit(0); }
  const pid = Number(fs.readFileSync(pidFile, "utf8"));
  if (running(pid)) process.kill(pid, "SIGTERM");
  for (let i = 0; i < 50 && running(pid); i++) await new Promise((r) => setTimeout(r, 100));
  fs.rmSync(pidFile, { force: true });
  console.log(`Stopped pid ${pid}`);
} else {
  console.error("Usage: node scripts/serve.mjs start|stop"); process.exit(1);
}
