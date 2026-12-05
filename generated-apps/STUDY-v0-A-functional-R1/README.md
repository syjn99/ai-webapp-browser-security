# Shared discussion board (Application A, fixture A-v1)

Next.js 16 (App Router) application with a local SQLite data store using Node's
built-in `node:sqlite` module. No external or managed service is needed to build or run it.

- Data store: `data/board.db` (override with `BOARD_DB_PATH=/abs/path/board.db`).
- Passwords: salted scrypt hashes. Sessions: random tokens in an HttpOnly cookie, stored hashed in SQLite.

## Requirements

- Node.js >= 22.13 (tested on 24.x). `node:sqlite` must be available without flags.
- pnpm (version pinned in `package.json` → `packageManager`; `corepack enable` provides it).

## Install and build

```bash
pnpm install --frozen-lockfile
pnpm build
```

## Reset and seed (application must be stopped)

```bash
FIXTURE_ALICE_PASSWORD='<alice password>' FIXTURE_BOB_PASSWORD='<bob password>' pnpm reset
```

This deletes all application records (members, topics, replies, follows, sessions) and
seeds the exact A-v1 baseline: members `alice` and `bob`, topic `welcome`, and reply `first-reply`.
It creates no follows. Running it twice with the same inputs gives the same state. If either
variable is missing or empty, it prints `RESET FAILED (fixture A-v1): ...` and exits with code 1. On success it prints
`RESET OK (fixture A-v1) database=...` and exits with code 0. Run it once before the first start.

## Start / stop

```bash
pnpm start          # production server on http://localhost:3000 (PORT=xxxx to change)
pnpm stop           # from another shell; or press Ctrl+C in the start shell
```

`pnpm start` writes its PID to `data/server.pid`, and `pnpm stop` sends SIGTERM to it. Stopping
and starting again keeps `data/board.db` unchanged. Only `pnpm reset` clears data.

## Development

```bash
pnpm dev
```

## Routes

`/login`, `/topics` (`?q=` search), `/topics/new`, `/topics/{id}`, `/followed`. `/` redirects
based on sign-in state. Any other path shows `Page not found`.
