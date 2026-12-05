# Shared discussion board (Application A, fixture A-v1)

Next.js 16 App Router app with a local SQLite data store (`node:sqlite`, built into Node). No external or managed service is needed to build or run it.

## Requirements

- Node.js 22.13 or newer (tested on Node 24)
- pnpm 9+ (`corepack enable` provides it)

## Data store

A single SQLite file at `data/board.db` (override with the `BOARD_DB_PATH` environment variable; use the same value for reset and start). It persists across stop/start. Sessions are stored in the same database, so reset also clears prior authentication state.

## Install and build

```sh
pnpm install --frozen-lockfile
pnpm build
```

## Reset and seed (application must be stopped)

```sh
FIXTURE_ALICE_PASSWORD='<alice password>' FIXTURE_BOB_PASSWORD='<bob password>' pnpm reset
```

- Drops and recreates all tables, then seeds members `alice` / `bob`, topic `welcome`, and reply `first-reply`, with no follows.
- Idempotent: running it twice with the same inputs gives the same baseline.
- Prints `reset succeeded: fixture A-v1 ...` and exits 0, or prints `reset failed (fixture A-v1): ...` and exits 1 (for example when either password variable is missing or empty).
- Passwords are stored only as salted scrypt hashes.

## Start

```sh
pnpm start            # http://localhost:3000 (set PORT to change it)
```

## Stop

Press `Ctrl+C` in the terminal running `pnpm start` (or send it SIGTERM). The data in `data/board.db` is kept; the next `pnpm start` uses it unchanged.

## Development

```sh
pnpm dev
```

## Notes

- Session cookie: HttpOnly, SameSite=Lax, opaque random token stored in the database.
- New topic and reply IDs are random and stable (`t-...`, `r-...`); discover them from the redirect URL and `data-*` attributes.
