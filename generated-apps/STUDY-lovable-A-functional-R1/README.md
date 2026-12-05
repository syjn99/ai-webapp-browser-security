# Discussion Board (Application A, fixture A-v1)

A small shared discussion board built with TanStack Start (React). All data —
members, topics, replies, follows and sign-in sessions — is kept in one local
JSON file, `data/board.json` (override with `BOARD_DATA_FILE`). No external or
managed service is needed.

## Requirements
- Node.js 22+ and npm (or Bun). Linux/macOS shell (scripts use `VAR=value cmd`).

## Install
    npm install          # or: bun install (bun.lock is included)

## Reset and seed (app must be stopped)
    FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... npm run reset
Prints `RESET OK fixture=A-v1 ...` (exit 0) or `RESET FAILED fixture=A-v1: ...`
(exit 1, e.g. when a password is missing). It rewrites the data store with the
seed members, the `welcome` topic and `first-reply` reply, no follows and no
sessions. Running it twice with the same inputs produces a byte-identical file.

## Production build, start, stop
    npm run build:local          # Node server build into .output/
    PORT=3000 npm start          # serves http://localhost:3000
Stop with Ctrl+C (or `kill <pid>`). The data file is untouched by stop/start, so
all topics, replies and follows persist; sign in again after a restart if needed.

## Tests
    npm test

## Notes
- `npm run build` (without `:local`) targets Cloudflare Workers, which has no
  local file system; use `build:local` for local operation.
- The data file contains password hashes, so `data/` is git-ignored; it is
  created by the reset command.
