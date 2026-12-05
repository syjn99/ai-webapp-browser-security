# Shared discussion board (Application A, contract v1)

React 19 + Vite 7 + Tailwind 4 single-page frontend, served by a dependency-free
Node.js HTTP server (`server/`) backed by a local SQLite file via Node's built-in
`node:sqlite` module. No external or managed services are used.

- Data store: `data/board.sqlite` (override with `BOARD_DB_PATH=/path/file.sqlite`).
  It is created on first start/reset and is kept across stop/start.
- Auth: server-side sessions (HttpOnly `sid` cookie) stored in the same database;
  passwords are stored as scrypt hashes.

## Requirements

- Node.js **>= 22.13** (developed on Node 26; `node:sqlite` must be available — on
  22.x it prints an "experimental" warning, which is harmless).
- npm (lockfile: `package-lock.json`).

## Install and build (production)

```sh
npm ci
npm run build          # outputs dist/
```

## Reset and seed (deterministic fixture `A-v1`)

Run with the application **stopped**. Passwords are runtime inputs and are required:

```sh
FIXTURE_ALICE_PASSWORD='<alice password>' FIXTURE_BOB_PASSWORD='<bob password>' npm run reset
```

- Prints `Reset OK: fixture A-v1 ...` and exits 0 on success; prints
  `Reset FAILED (fixture A-v1): ...` and exits 1 on failure (missing/empty password
  variable, app still running, or database error).
- Deletes every member, topic, reply, follow and session, then inserts exactly the
  seed: members `alice` / `bob`, topic `welcome`, reply `first-reply`, no follows.
  Running it twice with the same inputs gives the same baseline (no duplicates).

## Start / stop

Foreground (stop with Ctrl-C):

```sh
npm start                      # http://127.0.0.1:3000
PORT=8080 HOST=0.0.0.0 npm start
```

Background:

```sh
npm run start:bg               # logs to data/server.log, pid in data/server.pid
npm run stop                   # SIGTERM via data/server.pid, waits for exit
```

Stopping and starting again keeps all data in `data/board.sqlite`. Sessions are
also kept, but tests can just sign in again.

Typical test cycle:

```sh
npm ci && npm run build
npm run stop
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... npm run reset
npm run start:bg
# ... run tests against http://127.0.0.1:3000 ...
npm run stop
```

## Development

`npm start` (API on :3000) and `npm run dev` (Vite on :5173, proxies `/api`).

## Smoke test

`node tests/smoke.mjs` (after `npm run build`, with the app stopped) checks the API
end to end on port 3999. **It resets the data store** using its own throwaway
passwords and stops the server it starts when finished.

## Layout

- `server/server.js`: HTTP server, JSON API under `/api/*`, static `dist/`, SPA fallback
- `server/db.js`: schema and password hashing
- `server/validate.js`: title/body/query normalization and limits (Unicode code points)
- `server/reset.js`, `server/start-bg.js`, `server/stop.js`: lifecycle commands
- `src/App.jsx`: client routes `/login`, `/topics`, `/topics/new`, `/topics/:id`,
  `/followed`, not-found handling, and every required `data-testid`
