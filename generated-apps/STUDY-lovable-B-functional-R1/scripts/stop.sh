#!/usr/bin/env sh
# Stop the app started by scripts/start.sh. Data store is left untouched.
cd "$(dirname "$0")/.."
if [ -f data/server.pid ]; then kill "$(cat data/server.pid)" 2>/dev/null; rm -f data/server.pid; echo "Stopped"; else echo "Not running"; fi
