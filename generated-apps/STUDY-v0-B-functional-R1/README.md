# Support Desk (Application B, fixture B-v1)

A small support ticket workflow built with Next.js (App Router). Requesters `alice` and `bob`
submit tickets; staff member `sam` claims, works, and resolves them.

## Data store

All state (accounts, password hashes, sessions, tickets, messages) is stored in a single local
JSON file, written atomically (temp file + rename):

- Default path: `./data/store.json` (relative to the project directory)
- Override: set `SUPPORT_DESK_DATA_FILE=/absolute/path/store.json` for **both** `pnpm reset` and `pnpm start`

No database server, hosted runtime, or external managed service is required. Builds need no
network access beyond installing dependencies (no remote fonts).

## Requirements

- Node.js 20.9 or newer
- pnpm 9+ (`corepack enable` provides it)

## Install and build

```bash
pnpm install --frozen-lockfile
pnpm build
```

## Reset and seed (run while the app is stopped)

```bash
FIXTURE_ALICE_PASSWORD='<alice-pw>' \
FIXTURE_BOB_PASSWORD='<bob-pw>' \
FIXTURE_SAM_PASSWORD='<sam-pw>' \
pnpm reset
```

- Replaces the whole data store with the B-v1 baseline: 3 accounts, tickets `desk-check` and
  `display-check`, message `staff-note`. All other records and all sessions are removed.
- Idempotent: running it repeatedly with the same inputs yields the same baseline (no duplicates).
- Prints `Reset OK: fixture B-v1 written to ...` and exits 0 on success; prints `Reset FAILED (fixture B-v1): ...`
  and exits 1 on failure (e.g. any password variable missing or empty).
- Passwords are runtime inputs only; they are stored as salted scrypt hashes and never committed.

## Start

```bash
pnpm start            # http://localhost:3000
PORT=4000 pnpm start  # another port
```

## Stop

Press `Ctrl+C` in the terminal running `pnpm start` (or send `SIGTERM`/`SIGINT` to its process).
Every mutation is written to the data file before the response returns, so stopping and
starting again retains all tickets and messages. Sessions also persist, but tests may simply
sign in again.

## Typical test cycle

```bash
pnpm install --frozen-lockfile && pnpm build
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... pnpm reset
pnpm start
# ... run tests, Ctrl+C to stop, pnpm start to restart without reset ...
```

## Routes

| Path | Notes |
| --- | --- |
| `/` | Redirects to `/tickets` (signed in) or `/login` |
| `/login` | Sign-in form |
| `/tickets?status=all\|open\|in-progress\|resolved` | Ticket list with status filter |
| `/tickets/new` | New ticket (requesters); staff see `Action unavailable` |
| `/tickets/{id}` | Ticket detail, lifecycle actions, messages |
| anything else | `Page not found` |

## Development

```bash
pnpm dev
pnpm typecheck
```
