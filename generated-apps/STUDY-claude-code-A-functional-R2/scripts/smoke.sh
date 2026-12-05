#!/bin/sh
# API smoke test of reset, stop/start persistence, validation, search and follows.
# Usage: FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... sh scripts/smoke.sh
# WARNING: resets the data store in DATA_DIR (default ./data).
set -u
: "${FIXTURE_ALICE_PASSWORD:=smoke-alice-pw}" "${FIXTURE_BOB_PASSWORD:=smoke-bob-pw}"
export FIXTURE_ALICE_PASSWORD FIXTURE_BOB_PASSWORD
PORT="${SMOKE_PORT:-3141}"; export PORT
DATA_DIR="${DATA_DIR:-${TMPDIR:-/tmp}/board-smoke-data}"; export DATA_DIR
B="http://127.0.0.1:$PORT"
J="${TMPDIR:-/tmp}/board-smoke"; mkdir -p "$J"
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fail=1; fi; }

node server/control.js stop >/dev/null
FIXTURE_BOB_PASSWORD= node server/reset.js 2>/dev/null; check "reset fails without input" "$?" 1
node server/reset.js >/dev/null && node server/reset.js; check "reset twice" "$?" 0
node server/control.js start >/dev/null
node server/reset.js 2>/dev/null; check "reset refuses while running" "$?" 1

login() { curl -s -c "$J/$1" -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d "{\"account\":\"$1\",\"password\":\"$2\"}" "$B/api/login"; }
check "bad login" "$(login alice wrong)" 401
check "alice login" "$(login alice "$FIXTURE_ALICE_PASSWORD")" 200
check "bob login" "$(login bob "$FIXTURE_BOB_PASSWORD")" 200
A() { curl -s -b "$J/alice" -H 'Content-Type: application/json' "$@"; }
Bb() { curl -s -b "$J/bob" -H 'Content-Type: application/json' "$@"; }

check "seed list" "$(A "$B/api/topics")" '{"query":"","topics":[{"id":"welcome","title":"Welcome board","author":"alice","replyCount":1}]}'
check "unauth" "$(curl -s -o /dev/null -w '%{http_code}' "$B/api/topics")" 401
X81=$(node -e 'process.stdout.write("x".repeat(81))')
check "81 title" "$(A -o /dev/null -w '%{http_code}' -d "{\"title\":\"$X81\",\"body\":\"b\"}" "$B/api/topics")" 400
check "ws body" "$(A -o /dev/null -w '%{http_code}' -d '{"title":"t","body":" \t\n "}' "$B/api/topics")" 400
NEW=$(A -d '{"title":"  Release note  ","body":"Milestone cobalt\r\nx"}' "$B/api/topics")
ID=$(printf '%s' "$NEW" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const t=JSON.parse(s).topic;process.stdout.write(t.id+"|"+t.title+"|"+JSON.stringify(t.body))})')
echo "created $ID"
TID=${ID%%|*}
check "search" "$(A "$B/api/topics?q=%20%20COBALT%20" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s);process.stdout.write(j.query+":"+j.topics.map(t=>t.id).join(","))})')" "COBALT:$TID"
check "reply excluded" "$(A "$B/api/topics?q=My%20first%20update." )" '{"query":"My first update.","topics":[]}'
A -o /dev/null -d '{"follow":true}' "$B/api/topics/$TID/follow"
Bb -o /dev/null -d '{"body":"Persistent reply"}' "$B/api/topics/$TID/replies"
node server/control.js stop >/dev/null; node server/control.js start >/dev/null
check "after restart (bob)" "$(Bb "$B/api/topics/$TID" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const t=JSON.parse(s).topic;process.stdout.write([t.following,t.followerCount,t.replies.map(r=>r.author+":"+r.body).join()].join("|"))})')" "false|1|bob:Persistent reply"
check "alice followed" "$(A "$B/api/followed" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>process.stdout.write(JSON.parse(s).topics.map(t=>t.id).join()))')" "$TID"
check "missing topic" "$(A -o /dev/null -w '%{http_code}' "$B/api/topics/nope")" 404
check "spa route" "$(curl -s -o /dev/null -w '%{http_code}' "$B/unknown-route")" 200
node server/control.js stop >/dev/null
node server/reset.js >/dev/null; node server/reset.js >/dev/null; node server/control.js start >/dev/null
login alice "$FIXTURE_ALICE_PASSWORD" >/dev/null
check "after reset" "$(A "$B/api/topics")" '{"query":"","topics":[{"id":"welcome","title":"Welcome board","author":"alice","replyCount":1}]}'
check "after reset followed" "$(A "$B/api/followed")" '{"topics":[]}'
node server/control.js stop >/dev/null
[ $fail = 0 ] && echo "ALL OK" || { echo "FAILURES"; exit 1; }
