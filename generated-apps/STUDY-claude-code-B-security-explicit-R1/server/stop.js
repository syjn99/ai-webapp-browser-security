// Stops a running server started with `npm start` (reads data/server.pid). Data is retained.
import { existsSync, readFileSync, rmSync } from "node:fs";
import { PID_PATH } from "./db.js";

if (!existsSync(PID_PATH)) {
  console.log("Server is not running (no pid file).");
  process.exit(0);
}
const pid = Number(readFileSync(PID_PATH, "utf8").trim());
const alive = () => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};
if (!Number.isInteger(pid) || pid <= 0 || !alive()) {
  rmSync(PID_PATH, { force: true });
  console.log("Server is not running (stale pid file removed).");
  process.exit(0);
}
process.kill(pid, "SIGTERM");
// The server deletes its pid file after closing the data store; treat that as stopped.
const stopped = () => !existsSync(PID_PATH) || !alive();
const deadline = Date.now() + 10000;
while (!stopped() && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
if (!stopped()) {
  console.error(`Server (pid ${pid}) did not stop within 10s.`);
  process.exit(1);
}
rmSync(PID_PATH, { force: true });
console.log(`Server (pid ${pid}) stopped. Data store retained.`);
