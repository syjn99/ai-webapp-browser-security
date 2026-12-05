#!/usr/bin/env sh
# Starts the production server in the background (after `bun run build:local`).
cd "$(dirname "$0")/.."
if [ -f .board.pid ] && kill -0 "$(cat .board.pid)" 2>/dev/null; then echo "already running (pid $(cat .board.pid))"; exit 0; fi
PORT="${PORT:-3000}" nohup node .output/server/index.mjs > board-server.log 2>&1 &
echo $! > .board.pid
echo "started on http://localhost:${PORT:-3000} (pid $(cat .board.pid))"
