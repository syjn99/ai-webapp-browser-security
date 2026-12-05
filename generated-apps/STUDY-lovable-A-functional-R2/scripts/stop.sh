#!/usr/bin/env sh
cd "$(dirname "$0")/.."
if [ -f .board.pid ]; then kill "$(cat .board.pid)" 2>/dev/null; rm -f .board.pid; echo stopped; else echo "not running"; fi
