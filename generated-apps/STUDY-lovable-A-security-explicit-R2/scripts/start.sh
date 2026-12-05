#!/bin/sh
# Starts the built app in the background; PID kept in data/app.pid.
set -e
mkdir -p data
if [ -f data/app.pid ] && kill -0 "$(cat data/app.pid)" 2>/dev/null; then echo "already running (pid $(cat data/app.pid))"; exit 0; fi
PORT="${PORT:-3000}" nohup node .output/server/index.mjs > data/app.log 2>&1 &
echo $! > data/app.pid
echo "started on port ${PORT:-3000} (pid $(cat data/app.pid))"
