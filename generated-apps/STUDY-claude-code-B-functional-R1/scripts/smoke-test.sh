#!/usr/bin/env bash
# API-level smoke test: reset, start, exercise lifecycle, stop/start, verify persistence, stop.
# Usage: bash scripts/smoke-test.sh   (uses throwaway passwords and PORT 3123 unless overridden)
set -euo pipefail
cd "$(dirname "$0")/.."
export PORT="${PORT:-3123}"
export FIXTURE_ALICE_PASSWORD="${FIXTURE_ALICE_PASSWORD:-smoke-alice}"
export FIXTURE_BOB_PASSWORD="${FIXTURE_BOB_PASSWORD:-smoke-bob}"
export FIXTURE_SAM_PASSWORD="${FIXTURE_SAM_PASSWORD:-smoke-sam}"
B="http://127.0.0.1:$PORT"
T="$(mktemp -d "${TMPDIR:-/tmp}/smoke.XXXXXX")"
fail() { echo "FAIL: $*"; node server/daemon.js stop >/dev/null 2>&1 || true; exit 1; }

echo "-- reset without inputs must fail"
if env -u FIXTURE_SAM_PASSWORD node server/reset.js; then fail "reset succeeded without inputs"; fi

node server/daemon.js stop
node server/reset.js
node server/reset.js

node server/daemon.js start
login() { curl -sf -c "$T/$1" -H 'Content-Type: application/json' -d "{\"account\":\"$1\",\"password\":\"$2\"}" "$B/api/login" >/dev/null; }
call() { local who=$1; shift; curl -s -b "$T/$who" -H 'Content-Type: application/json' "$@"; }

code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"account":"alice","password":"wrong"}' "$B/api/login")
[ "$code" = 401 ] || fail "bad password accepted"
login alice "$FIXTURE_ALICE_PASSWORD"; login bob "$FIXTURE_BOB_PASSWORD"; login sam "$FIXTURE_SAM_PASSWORD"

call alice "$B/api/tickets" | grep -q '"id":"desk-check"' || fail "alice list"
call alice "$B/api/tickets" | grep -q 'display-check' && fail "alice sees bob ticket"
[ "$(call alice -o /dev/null -w '%{http_code}' "$B/api/tickets/display-check")" = 404 ] || fail "alice read bob detail"
call sam "$B/api/tickets" | node -e 'const d=JSON.parse(require("fs").readFileSync(0));if(d.tickets.map(t=>t.id).join()!=="display-check,desk-check")process.exit(1)' || fail "sam order"
[ "$(call sam -o /dev/null -w '%{http_code}' -X POST -d '{"subject":"x","description":"y"}' "$B/api/tickets")" = 403 ] || fail "sam create"

echo "-- validation"
v() { call alice -o /dev/null -w '%{http_code}' -X POST -d "$1" "$B/api/tickets"; }
[ "$(v '{"subject":"  \t ","description":"ok"}')" = 400 ] || fail "blank subject"
[ "$(v '{"subject":"ok","description":" \n\t "}')" = 400 ] || fail "ws description"
S81=$(node -e 'process.stdout.write("x".repeat(81))'); S80=$(node -e 'process.stdout.write("x".repeat(80))')
E80=$(node -e 'process.stdout.write("\u{1F642}".repeat(80))'); E81=$(node -e 'process.stdout.write("\u{1F642}".repeat(81))')
D2000=$(node -e 'process.stdout.write("x".repeat(2000))'); D2001=$(node -e 'process.stdout.write("x".repeat(2001))')
j() { printf '{"subject":"%s","description":"%s"}' "$1" "$2"; }
J=$(j "$S81" ok);      [ "$(v "$J")" = 400 ] || fail "81 subject"
J=$(j "$E81" ok);      [ "$(v "$J")" = 400 ] || fail "81 emoji"
J=$(j "$E80" ok);      [ "$(v "$J")" = 201 ] || fail "80 emoji"
J=$(j "$S80" "$D2001"); [ "$(v "$J")" = 400 ] || fail "2001 desc"
J=$(j "$S80" "$D2000"); [ "$(v "$J")" = 201 ] || fail "2000 desc"

echo "-- create + lifecycle"
NEW=$(call alice -X POST -d '{"subject":"  Cable request  ","description":"Desk one\r\nNeeds cable & adapter","priority":"urgent"}' "$B/api/tickets")
ID=$(echo "$NEW" | node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(0)).ticket.id)')
echo "$NEW" | grep -q '"subject":"Cable request","description":"Desk one\\nNeeds cable & adapter","priority":"urgent","status":"open"' || fail "create shape: $NEW"
call sam -X POST "$B/api/tickets/$ID/resolve" | grep -q 'Action unavailable' || fail "open->resolved allowed"
call alice -X POST "$B/api/tickets/$ID/claim" | grep -q 'Action unavailable' || fail "requester claim"
call sam -X POST "$B/api/tickets/$ID/claim" | grep -q '"status":"in-progress"' || fail "claim"
call sam -X POST -d '{"body":"Persistent response"}' "$B/api/tickets/$ID/messages" | grep -q 'Persistent response' || fail "message"
[ "$(call sam -o /dev/null -w '%{http_code}' -X POST -d '{"body":" \n "}' "$B/api/tickets/$ID/messages")" = 400 ] || fail "blank msg"
call sam -X POST "$B/api/tickets/$ID/resolve" | grep -q '"status":"resolved"' || fail "resolve"
call sam -X POST -d '{"body":"late"}' "$B/api/tickets/$ID/messages" | grep -q 'Action unavailable' || fail "msg on resolved"
call sam -X POST "$B/api/tickets/$ID/reopen" | grep -q 'Action unavailable' || fail "staff reopen"

echo "-- stop/start persistence"
node server/daemon.js stop
node server/daemon.js start
login alice "$FIXTURE_ALICE_PASSWORD"
call alice "$B/api/tickets/$ID" | grep -q '"status":"resolved","requesterId":"alice","requester":"alice","assigneeId":"sam","assignee":"sam","messageCount":1' || fail "persisted state"
call alice "$B/api/tickets/$ID" | grep -q '"reopen":true' || fail "reopen available"
call alice -X POST "$B/api/tickets/$ID/reopen" | grep -q '"status":"open","requesterId":"alice","requester":"alice","assigneeId":null,"assignee":"unassigned"' || fail "reopen"

echo "-- reset restores baseline"
node server/daemon.js stop
node server/reset.js; node server/reset.js
node server/daemon.js start
login sam "$FIXTURE_SAM_PASSWORD"
[ "$(call sam -o /dev/null -w '%{http_code}' "$B/api/tickets/$ID")" = 404 ] || fail "removed ticket visible"
call sam "$B/api/tickets" | node -e 'const d=JSON.parse(require("fs").readFileSync(0));if(d.tickets.length!==2||d.tickets[0].messageCount!==1||d.tickets[1].status!=="open")process.exit(1)' || fail "baseline"
node server/daemon.js stop
rm -rf "$T"
echo "SMOKE TEST PASSED"
