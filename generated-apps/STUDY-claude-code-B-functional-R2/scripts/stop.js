// Stops a server started with `npm start` (reads data/server.pid).
// The server removes its pid file as the last step of a clean shutdown.
import fs from "node:fs";
import { PID_FILE, isPidAlive, readRunningPid } from "../server/store.js";

const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

const pid = readRunningPid();
if (!pid) {
  if (fs.existsSync(PID_FILE)) fs.rmSync(PID_FILE);
  console.log("Server is not running.");
  process.exit(0);
}
process.kill(pid, "SIGTERM");
const deadline = Date.now() + 10000;
while (isPidAlive(pid) && fs.existsSync(PID_FILE) && Date.now() < deadline) sleep(50);
if (fs.existsSync(PID_FILE) && isPidAlive(pid)) {
  console.error(`Server (pid ${pid}) did not stop within 10s.`);
  process.exit(1);
}
// Give the process a moment to exit after its clean shutdown.
const exitDeadline = Date.now() + 2000;
while (isPidAlive(pid) && Date.now() < exitDeadline) sleep(50);
if (fs.existsSync(PID_FILE)) fs.rmSync(PID_FILE);
console.log(`Server stopped (pid ${pid}).`);
