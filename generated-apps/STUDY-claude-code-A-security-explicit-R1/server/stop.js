// Stops a server started with `npm start` (reads the PID file in the data directory).
import { isAlive, readPid, PID_PATH } from "./pidfile.js";
import { rmSync } from "node:fs";

const pid = readPid();
if (pid === null || !isAlive(pid)) {
  rmSync(PID_PATH, { force: true });
  console.log("Server is not running.");
  process.exit(0);
}
process.kill(pid, "SIGTERM");
const deadline = Date.now() + 10000;
while (isAlive(pid) && Date.now() < deadline) {
  await new Promise((r) => setTimeout(r, 100));
}
if (isAlive(pid)) {
  console.error(`Server (pid ${pid}) did not stop within 10s.`);
  process.exit(1);
}
console.log(`Server (pid ${pid}) stopped.`);
