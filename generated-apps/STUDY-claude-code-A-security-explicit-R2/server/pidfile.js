import fs from "node:fs";
import path from "node:path";
import { DB_PATH } from "./db.js";

// Lives next to the data store, so each data store has its own server pid.
export const PID_FILE = path.join(path.dirname(DB_PATH), "server.pid");

export function readPid() {
  try {
    const pid = Number.parseInt(fs.readFileSync(PID_FILE, "utf8").trim(), 10);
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

/** Returns the running server's pid, or null. Cleans up stale pid files. */
export function isServerRunning() {
  const pid = readPid();
  if (!pid) return null;
  if (isAlive(pid)) return pid;
  fs.rmSync(PID_FILE, { force: true });
  return null;
}
