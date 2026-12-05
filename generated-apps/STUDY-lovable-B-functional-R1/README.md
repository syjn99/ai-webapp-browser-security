# Support Desk (Application B, fixture B-v1)

TanStack Start (React) app. Data lives in a local JSON file, `data/db.json`
(override with `DATA_FILE=/abs/path.json`). No hosted or managed service is needed.

## Requirements
Node.js 22+ and npm (or Bun). Install: `npm install` (or `bun install`; `bun.lock` is included).

## Reset and seed (app must be stopped)
```sh
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... npm run reset
```
Prints `Reset OK: fixture B-v1 ...` or `Reset FAILED ...` (exit 1, e.g. a password is missing).
Rewrites the whole store: seed accounts/tickets/messages only, all sessions removed. Running it
twice with the same inputs gives the same baseline.

## Production build, start, stop
```sh
npm run build:local          # NITRO_PRESET=node-server vite build -> .output/
npm run start:bg             # background, PORT defaults to 3000, pid in data/server.pid
npm run stop                 # stops it; data/db.json is kept
# or foreground: PORT=3000 npm start   (Ctrl+C to stop)
```
Run all commands from the project root (the store path is relative to it unless `DATA_FILE` is set).
Stop/start never touches the data store; only `npm run reset` does.

## Development
`npm run dev` (port 8080). Tests: `npx vitest run`.

## Known limitation
The file store uses Node `fs`, so the app runs on a Node server (local). It does not persist on
Lovable's hosted Cloudflare Workers deployment.
