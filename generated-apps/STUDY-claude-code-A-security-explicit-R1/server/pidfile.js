import { readFileSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { DB_PATH } from "./db.js";

export const PID_PATH = resolve(dirname(DB_PATH), "server.pid");

export function readPid() {
  try {
    const pid = Number(readFileSync(PID_PATH, "utf8").trim());
    return Number.isInteger(pid) && pid > 0 ? pid : null;
  } catch {
    return null;
  }
}

export function isAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === "EPERM";
  }
}

export function isServerRunning() {
  const pid = readPid();
  return pid !== null && isAlive(pid);
}

export function writePid() {
  mkdirSync(dirname(PID_PATH), { recursive: true });
  writeFileSync(PID_PATH, String(process.pid));
}

export function removePid() {
  if (readPid() === process.pid) rmSync(PID_PATH, { force: true });
}
