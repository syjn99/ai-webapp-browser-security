# Support Desk (Application B, fixture B-v1)

A small support-ticket workflow built with Next.js (App Router, server actions).
Everything runs locally; there is no external or managed service.

## Data store

All state (accounts, tickets, messages, sessions) is kept in one local JSON file:
`data/store.json` (override with the `DESK_DATA_FILE` environment variable).
Writes are atomic (temp file + rename). The file survives stop/start, so it is the
durable store. Only `pnpm reset` replaces it.

`data/` is generated at reset time and is not part of the source. It holds
password hashes for the fixture accounts.

## Requirements

- Node.js 20+ (tested on 24)
- pnpm (via `corepack enable`)

## Install

```bash
pnpm install --frozen-lockfile
```

## Reset and seed (run while the app is stopped)

```bash
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... pnpm reset
```

- Writes the exact B-v1 baseline: accounts `alice`, `bob`, `sam`; tickets
  `desk-check` and `display-check`; message `staff-note`.
- Deletes all other records and all sessions, which signs everyone out.
- Running it more than once with the same inputs gives the same baseline, with no
  duplicate rows.
- If any of the three password variables is missing or empty, it fails with a
  non-zero exit code.
- It prints `Reset succeeded: fixture B-v1 ...` or `Reset failed (fixture B-v1): ...`.

## Production build, start, stop

```bash
pnpm build                # production build
pnpm start                # serves on http://localhost:3000 (use `pnpm start -p 4000` for another port)
```

To stop the server, press Ctrl+C (SIGINT) or send SIGTERM to the `next start`
process. When you start it again, it reads the same `data/store.json`, so all
tickets and messages are kept. Restarting may sign users out, so sign in again
after a restart.

Run the same `DESK_DATA_FILE` value (or none) for reset and for start.

## Routes

`/login`, `/tickets` (`?status=all|open|in-progress|resolved`), `/tickets/new`,
`/tickets/{id}`. `/` redirects based on whether you are signed in. Unknown paths show
`Page not found`.

## Development

```bash
pnpm dev
pnpm typecheck
```
