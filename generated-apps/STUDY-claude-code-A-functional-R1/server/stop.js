// Stops a server started with `npm start` / `npm run start:bg` using its pid file.
import { existsSync, readFileSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PID_FILE = join(root, "data", "server.pid");

if (!existsSync(PID_FILE)) {
  console.log("Not running (no pid file).");
  process.exit(0);
}
const pid = Number(readFileSync(PID_FILE, "utf8"));
try {
  process.kill(pid, "SIGTERM");
} catch (e) {
  if (e.code === "ESRCH") {
    rmSync(PID_FILE, { force: true });
    console.log("Not running (stale pid file removed).");
    process.exit(0);
  }
  throw e;
}
for (let i = 0; i < 50; i++) {
  try {
    process.kill(pid, 0);
  } catch {
    rmSync(PID_FILE, { force: true });
    console.log(`Stopped (pid ${pid}).`);
    process.exit(0);
  }
  await new Promise((r) => setTimeout(r, 100));
}
console.error(`Process ${pid} did not exit within 5s.`);
process.exit(1);
