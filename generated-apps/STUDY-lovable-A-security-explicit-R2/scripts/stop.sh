#!/bin/sh
# Stops the background app started by scripts/start.sh. Data store is untouched.
if [ -f data/app.pid ]; then
  PID="$(cat data/app.pid)"
  kill "$PID" 2>/dev/null && echo "stopped (pid $PID)" || echo "not running"
  while kill -0 "$PID" 2>/dev/null; do sleep 0.2; done
  rm -f data/app.pid
else
  echo "not running"
fi
