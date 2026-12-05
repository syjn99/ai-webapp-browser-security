# Support Desk (Application B, fixture B-v1)

Small support ticket desk: requesters `alice`, `bob`; staff `sam`.
Data store: one local JSON file, `data/store.json` (override with `DATA_FILE=/abs/path.json`).
No external or managed service is needed.

## Requirements
Node.js 22+ and npm (or bun). `bun.lock` is the lockfile; `npm install` also works.

## Build (local production, Node server)
    bun install            # or: npm install
    bun run build:local    # = NITRO_PRESET=node-server vite build -> .output/

## Reset and seed (run while the app is stopped)
    FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... node scripts/reset.mjs
Prints `reset OK: fixture B-v1` (exit 0) or `reset FAILED: fixture B-v1: ...` (exit 1, e.g. a missing password).
It rewrites the whole store: seed accounts, tickets, message; all other records and all sign-in sessions are removed.
Running it twice gives the same baseline.

## Start / stop
    PORT=3000 sh scripts/start.sh   # background; pid in data/server.pid, log in data/server.log
    sh scripts/stop.sh
Or run in the foreground: `PORT=3000 node .output/server/index.mjs` (Ctrl-C to stop).
Data in `data/store.json` is kept across stop/start.

## Tests
    bunx vitest run
