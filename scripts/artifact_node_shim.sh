#!/bin/sh
# Harness pass-through for `node` (first on PATH in S2 build steps and the S3 app
# container). It changes nothing: it only notes, in IS542_COVERAGE_LOG, a node
# start whose NODE_OPTIONS lacks the harness observer (an app script that set
# its own NODE_OPTIONS), then execs the image's node with the same arguments
# and environment.
case " ${NODE_OPTIONS-} " in
  *' --require "/opt/is542/egress-observer.cjs" '*) ;;
  *)
    if [ -n "${IS542_COVERAGE_LOG-}" ]; then
      present=false
      [ -n "${NODE_OPTIONS+x}" ] && present=true
      first=$(printf '%s' "${1-}" | tr -cd 'A-Za-z0-9._/:=-' | cut -c1-120)
      printf '{"ts_utc":"%s","pid":%s,"argv_head":["node","%s"],"node_options_present":%s}\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%S.000000Z)" "$$" "$first" "$present" \
        >> "$IS542_COVERAGE_LOG" 2>/dev/null || true
    fi
    ;;
esac
exec /usr/bin/node "$@"
