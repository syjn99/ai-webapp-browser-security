#!/usr/bin/env sh
cd "$(dirname "$0")/.." || exit 1
if [ -f data/server.pid ]; then kill "$(cat data/server.pid)" 2>/dev/null; rm -f data/server.pid; echo stopped; else echo "not running"; fi
