// Starts the server detached in the background; logs go to data/server.log.
import { spawn } from "node:child_process";
import { mkdirSync, openSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
mkdirSync(join(root, "data"), { recursive: true });
const log = openSync(join(root, "data", "server.log"), "a");
const child = spawn(process.execPath, [join(root, "server", "server.js")], {
  cwd: root,
  detached: true,
  stdio: ["ignore", log, log],
  env: process.env,
});
child.unref();
console.log(`Started in background (pid ${child.pid}); logs in data/server.log`);
