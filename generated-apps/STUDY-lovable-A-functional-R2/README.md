# Shared Board (Application A, fixture A-v1)

A small shared discussion board. Stack: TanStack Start (React 19) with server functions; data store is a
single local JSON file (`data/board.json`, override with `BOARD_DATA_FILE`) written atomically.
No external or managed service is required.

## Requirements
- Node.js 22+ and Bun 1.x (or npm) for installing dependencies.

## Install
    bun install --frozen-lockfile

## Reset and seed (app must be stopped)
    FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... bun run reset
Prints `reset OK (fixture A-v1)` or `reset FAILED (fixture A-v1): ...` (non-zero exit). Missing or empty
passwords fail. It rewrites the whole store: seed members, topic `welcome`, reply `first-reply`, no follows,
no sessions. Running it twice with the same inputs yields the identical file.

## Production build, start, stop
    bun run build:local        # NITRO_PRESET=node-server vite build  -> .output/
    PORT=3000 bun run start:bg # background; pid in .board.pid, log in board-server.log
    bun run stop
(`bun run start` runs the server in the foreground; stop it with Ctrl+C.)
Data persists across stop/start because it lives in `data/board.json`. Run the server from the project root
(or set `BOARD_DATA_FILE` to an absolute path) so the start and reset commands use the same file.

## Development
    bun run dev

## Notes
- The default Lovable hosted build targets Cloudflare Workers, which has no local filesystem; this app's
  file-based store is intended for the local Node build above.
