# Shared discussion board (Application A, fixture A-v1)

React 19 + Vite + Tailwind client, served by a small Node.js HTTP server that stores everything
in a local SQLite file through Node's built-in `node:sqlite` module. No external or managed services;
the only npm dependencies are the client build tools in `package.json` / `package-lock.json`.

## Requirements

- Node.js **22.13 or newer** (needs built-in `node:sqlite`; developed with Node 26), npm.

## Layout

| Path | Purpose |
| --- | --- |
| `src/` | React client (`App.jsx`: router, pages, all `data-testid`s) |
| `src/shared/validate.js` | Title/body/query normalization and limits, shared by client and server |
| `server/index.js` | Production server: JSON API under `/api/*`, static files from `dist/`, SPA fallback |
| `server/db.js` | SQLite schema, password hashing (scrypt), paths |
| `server/reset.js` | Deterministic reset and seed |
| `server/control.js` | Background start / stop / status helpers |
| `scripts/smoke.sh` | API-level smoke test (isolated temp data dir, port 3141) |
| `scripts/e2e.mjs` | Optional Playwright browser test of scenarios A-01 to A-08 |
| `data/` | Created at runtime: `board.sqlite` (the data store), `server.pid`, `server.log` |

## Build

```sh
npm ci
npm run build        # writes dist/
```

## Reset and seed (application must be stopped)

```sh
FIXTURE_ALICE_PASSWORD='…' FIXTURE_BOB_PASSWORD='…' npm run reset
```

- This deletes the data store (`data/board.sqlite` plus its WAL files) and rebuilds it with exactly
  members `alice`/`bob`, topic `welcome`, and reply `first-reply`. There are no follows and no sessions.
- On success it prints `Reset OK: fixture A-v1 {counts}` and exits 0. On failure it prints
  `Reset FAILED (fixture A-v1): …` and exits 1. It fails if either password variable is missing or
  empty, or if the server's pid file points to a live process.
- Running it twice with the same inputs gives the same baseline. Passwords are stored only as salted
  scrypt hashes.

## Start / stop

Background (recommended for tests):

```sh
npm run start:bg     # starts the server detached, waits until listening, logs to data/server.log
npm run status
npm run stop         # SIGTERM, waits for exit; data/board.sqlite is kept
```

Foreground: `npm start` (stop with Ctrl-C).

The default URL is `http://127.0.0.1:3000`. Environment options:
- `PORT`, `HOST`
- `DATA_DIR` (default `./data`): use the same value for reset, start and stop.

Stopping and starting keeps all topics, replies and follows, because they live in the SQLite file.
Sign-in sessions are cookies backed by the database. Reset removes them.

## Typical test cycle

```sh
npm ci && npm run build
npm run stop
FIXTURE_ALICE_PASSWORD=… FIXTURE_BOB_PASSWORD=… npm run reset
npm run start:bg
# … run browser tests against http://127.0.0.1:3000 …
npm run stop
```

## Development

Run `npm start` (API on :3000) and `npm run dev` (Vite on :5173, which proxies `/api` to :3000).

## Checks

- `sh scripts/smoke.sh`: API-level checks for reset, auth, validation, search, follows,
  restart persistence and reset-twice. Uses its own data dir and port and synthetic passwords.
- `node scripts/e2e.mjs path/to/playwright-core/index.mjs`: browser checks with local Google Chrome.
  `playwright-core` is not a project dependency; install it anywhere.

## Notes on behaviour

- The title is stripped of CR/LF and then trimmed of ASCII spaces/tabs: 1–80 code points.
- A topic body can be 1–2000 code points and a reply body 1–1000. CRLF/CR become LF. A body made only of
  spaces, tabs and LF is rejected. Everything else is preserved verbatim.
- Validation runs in the browser and again on the server. An invalid submission shows `Check fields`
  plus per-field messages and keeps the field values.
- Search is a case-insensitive literal substring match on title or body. The query is trimmed of ASCII
  space/tab/CR/LF and kept in the URL as `/topics?q=…`.
- New IDs are random (`t-…` for topics, `r-…` for replies). Order comes from an autoincrement
  creation sequence.
