import { execSync } from 'node:child_process';

try {
  const out = execSync("pkill -f 'node server/api.mjs' 2>/dev/null; true", { shell: '/bin/sh' });
  void out;
} catch {
  // no matching process
}
console.log('Support Desk API server stopped.');
