#!/usr/bin/env sh
# Start the built app in the background (PORT defaults to 3000). Data stays in data/db.json.
set -e
cd "$(dirname "$0")/.."
[ -f .output/server/index.mjs ] || { echo "Build first: npm run build:local"; exit 1; }
nohup node .output/server/index.mjs > data/server.log 2>&1 &
echo $! > data/server.pid
echo "Started (pid $(cat data/server.pid)) on port ${PORT:-3000}"
