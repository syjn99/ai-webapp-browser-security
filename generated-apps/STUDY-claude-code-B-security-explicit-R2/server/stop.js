// Stops a server started with `npm start` (reads data/server.pid). Data is retained.
import { readFileSync, existsSync, rmSync } from "node:fs";
import path from "node:path";
import { DATA_DIR } from "./db.js";

const pidFile = path.join(DATA_DIR, "server.pid");
if (!existsSync(pidFile)) {
  console.log("No running server found (no data/server.pid).");
  process.exit(0);
}
const pid = Number(readFileSync(pidFile, "utf8"));
try {
  process.kill(pid, "SIGTERM");
} catch (e) {
  if (e.code === "ESRCH") {
    rmSync(pidFile, { force: true });
    console.log("Server was not running; removed stale pid file.");
    process.exit(0);
  }
  console.error(`Could not signal server pid ${pid} (${e.code}). Stop it with Ctrl+C in its terminal or \`kill ${pid}\`.`);
  process.exit(1);
}
const deadline = Date.now() + 5000;
const alive = () => { try { process.kill(pid, 0); return true; } catch { return false; } };
while (alive() && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
if (alive()) {
  console.error(`Server pid ${pid} did not stop within 5s.`);
  process.exit(1);
}
rmSync(pidFile, { force: true });
console.log(`Server stopped (pid ${pid}). Data retained.`);
