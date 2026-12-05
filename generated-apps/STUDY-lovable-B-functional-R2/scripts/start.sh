#!/usr/bin/env sh
# Start the production server in the background; PID in data/server.pid.
cd "$(dirname "$0")/.." || exit 1
mkdir -p data
PORT="${PORT:-3000}" nohup node .output/server/index.mjs > data/server.log 2>&1 &
echo $! > data/server.pid
echo "started on http://localhost:${PORT:-3000} (pid $(cat data/server.pid))"
