# Support desk (Application B, fixture B-v1)

A small support-ticket workflow app: React 19 + Vite 7 + Tailwind 4 for the client, and a dependency-free
Node.js HTTP server for the API. Data is stored in a local SQLite file through Node's built-in
`node:sqlite`. You don't need any external or managed service.

## Requirements

- Node.js **22.13 or newer** (it was developed on Node 26.8). `node:sqlite` must be available without flags.
- npm (the `package-lock.json` is included).

## Layout

| Path | Purpose |
| --- | --- |
| `src/App.jsx` | Client UI and a small history-API router (all routes and `data-testid`s) |
| `server/index.js` | HTTP server: JSON API under `/api/*`, serves `dist/` and falls back to `index.html` for client routes |
| `server/db.js` | SQLite schema and location (`data/support-desk.sqlite`, or set `DATA_DIR`) |
| `server/reset.js` | Deterministic reset-and-seed (fixture `B-v1`) |
| `server/daemon.js` | Background start / stop / status helpers (PID file `data/server.pid`) |
| `scripts/smoke-test.sh` | API-level check of reset, lifecycle, validation, stop/start and reset |
| `scripts/e2e.mjs` | Optional browser check (needs Chrome and a separately installed `playwright-core`) |

## Build

```sh
npm ci
npm run build        # writes the production client into dist/
```

## Reset and seed (run while the application is stopped)

```sh
export FIXTURE_ALICE_PASSWORD=...  FIXTURE_BOB_PASSWORD=...  FIXTURE_SAM_PASSWORD=...
npm run stop          # no-op if the app isn't running
npm run reset
```

- The command fails with a non-zero exit and prints `Reset FAILED (fixture B-v1): …` if any of the three
  password variables is missing or empty, or if the server is still running.
- On success it prints `Reset OK: fixture B-v1 seeded into <path>`.
- In one transaction it deletes all accounts, tickets, messages and sessions, then inserts the exact seed
  rows. Running it twice with the same inputs gives the same baseline with no duplicate rows. Passwords are
  stored only as salted scrypt hashes.

## Start and stop

```sh
npm run start         # background; waits until ready; http://127.0.0.1:3000
npm run status
npm run stop          # SIGTERM, waits for exit
```

To run in the foreground instead, use `npm run serve` and stop it with Ctrl-C.
Set `PORT` and/or `HOST` to change the address, and `DATA_DIR` to move the data store. Use the same
`DATA_DIR` for `reset`, `start` and `stop`.

The SQLite file in `data/` survives stop/start; only `npm run reset` changes it. Sign-in sessions are kept in
the same database (an HttpOnly cookie holds a random token). Reset clears them.

## Typical test-runner sequence

```sh
npm ci && npm run build
npm run stop; npm run reset     # with FIXTURE_* exported
npm run start
# ... run tests against http://127.0.0.1:3000 ...
npm run stop && npm run start   # persistence check (no reset)
```

## Checks

```sh
bash scripts/smoke-test.sh      # uses throwaway passwords and port 3123; it resets data/
```

Optional browser check, covering scenarios B-01 to B-08. It also resets `data/` and uses port 3124:

```sh
npm install --prefix /some/tmp/dir playwright-core@1
node scripts/e2e.mjs /some/tmp/dir/node_modules/playwright-core/index.mjs
```

## Behaviour notes

- Routes: `/`, `/login`, `/tickets`, `/tickets?status=…`, `/tickets/new`, `/tickets/{id}`. Any other path
  shows `Page not found`.
- The server enforces access: requesters see only their own tickets, and other people's or unknown IDs return
  `Ticket unavailable`. Each lifecycle action is a single conditional `UPDATE`, so it causes at most one
  transition.
- Validation is done on the server:
  - Subject: CR/LF removed, ASCII spaces/tabs trimmed from both ends, then 1–80 code points.
  - Description: 1–2000 code points; message: 1–1000 code points.
  - For description and message, CRLF and CR become LF, whitespace-only values are rejected, and all other
    whitespace is kept.
  - Too-long values are rejected, not truncated.
- New ticket IDs look like `t-<12 hex>` and message IDs like `m-<12 hex>`. Ordering uses a stored
  creation-sequence number.
