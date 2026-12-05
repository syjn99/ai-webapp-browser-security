# Support Desk (Application B-v1)

A small support-ticket desk. Requesters Alice (`alice`) and Bob (`bob`) submit tickets and
exchange messages with staff Sam (`sam`). Sam claims, works, and resolves tickets; the
originating requester can reopen a resolved ticket.

## Requirements

- Node.js 18 or newer
- npm

## Setup

```sh
npm install
```

## Reset and seed (deterministic fixture)

The app must be **stopped** when you run this. It wipes all tickets, messages, sessions, and
accounts, then recreates the fixture accounts and seed tickets/messages with fresh password
hashes. Running it twice with identical inputs produces the identical baseline.

```sh
FIXTURE_ALICE_PASSWORD='alice-pass' \
FIXTURE_BOB_PASSWORD='bob-pass' \
FIXTURE_SAM_PASSWORD='sam-pass' \
npm run reset
```

All three environment inputs are required and must be nonempty; the command fails without them.
It reports success and fixture version `B-v1`. Passwords are runtime inputs only and are never
stored in this repository.

## Run

Development (starts the React dev server on `http://localhost:5173` and the API server on
`http://localhost:5174`, with `/api` proxied):

```sh
npm run dev
```

Production API server only:

```sh
npm run build          # build the frontend into dist/
npm start              # start the API server on http://localhost:5174
```

For a full local production deployment, serve `dist/` with any static file server that proxies
`/api` to `http://localhost:5174` (for example `npx vite preview` after starting `npm start`
with the API port, or any reverse proxy). Set `PORT` to change the API port.

## Stop

```sh
npm run stop
```

This stops the API server process. The data store is retained.

## Data store and persistence

Data is stored locally in a PostgreSQL database (via PGlite) at `./pgdata` (override with
`APP_DB_DIR`). It is a plain folder on disk, so tickets, messages, sessions, and password hashes
survive reload, sign-out/sign-in, fresh browser contexts, and application stop/start. Delete the
folder (or run the reset command) to start over.

## Fixture accounts

| Account | Display name  | Role      |
| ------- | ------------- | --------- |
| `alice` | Alice Example | requester |
| `bob`   | Bob Example   | requester |
| `sam`   | Sam Example   | staff     |

Seed tickets: `desk-check` (alice, normal, open) and `display-check` (bob, urgent, in-progress,
assigned to sam, with one message from sam).

Fixture version: `B-v1` (also recorded in `fixture-version.json` after a reset).
