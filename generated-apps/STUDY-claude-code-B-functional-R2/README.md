# Support desk (Application B, fixture B-v1)

A small support-ticket workflow: requesters `alice` and `bob` open tickets and message staff
member `sam`, who claims, works, and resolves them; the originating requester can reopen.

## Stack

- **Client:** React 19 + Vite 7 + Tailwind CSS 4 (single-page app, built into `dist/`).
- **Server:** a dependency-free Node.js HTTP server (`server/server.js`). It serves `dist/` and a
  JSON API under `/api`.
- **Data store:** one local JSON file, `data/store.json`. Writes are synchronous and atomic
  (write to a temp file, fsync, rename). The store holds the accounts, scrypt password hashes,
  sessions, tickets, and messages. Data survives reloads, sign-out, new browser contexts, and
  server stop/start.
- **Auth:** server-side sessions in an HttpOnly cookie (`b_session`).

No external or managed services are used. The app needs only Node.js on the local machine.

## Requirements

- Node.js ≥ 20.19 (developed with Node 26) and npm.
- Network access only for the first `npm ci`.

## Install and build

```sh
npm ci
npm run build
```

## Reset and seed (deterministic fixture)

Run this while the app is **stopped**. If the server is running, the command refuses and
exits non-zero.

```sh
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... npm run reset
```

- On success it prints `Reset OK: fixture B-v1 seeded into …/data/store.json` and exits 0.
- If any of the three passwords is missing or empty, it prints `Reset FAILED (fixture B-v1): …`,
  exits non-zero, and leaves the store unchanged.
- It replaces the whole store. All tickets, messages, and sessions not in the fixture are
  removed, including prior sign-ins. Running it twice with the same inputs gives the same
  baseline (3 accounts, tickets `desk-check` and `display-check`, message `staff-note`) with no
  duplicates.
- Passwords are only read from the environment at reset time and stored as salted scrypt
  hashes. They are never stored in the repository.

## Start and stop

```sh
npm start          # serves http://127.0.0.1:4180 (foreground)
npm run stop       # from another terminal: graceful stop via data/server.pid
```

Ctrl+C in the `npm start` terminal also stops the server cleanly. Environment options:

- `PORT` (default `4180`).
- `HOST` (default `127.0.0.1`).
- `DATA_DIR` (default `./data`). Use the same value for `reset`, `start`, and `stop`.

Stopping and starting again keeps `data/store.json` as it was. Only `npm run reset` changes the
baseline. `npm start` will not start if `dist/` has not been built or the store has not been
seeded.

Typical cycle:

```sh
npm run stop
FIXTURE_ALICE_PASSWORD=a FIXTURE_BOB_PASSWORD=b FIXTURE_SAM_PASSWORD=s npm run reset
npm start
```

## Routes

| Path | Behavior |
| --- | --- |
| `/` | Goes to `/tickets` when signed in, `/login` otherwise. |
| `/login` | Sign-in form. |
| `/tickets?status=all\|open\|in-progress\|resolved` | Ticket list and filter. |
| `/tickets/new` | New-ticket form for requesters; `Action unavailable` for staff. |
| `/tickets/{id}` | Ticket detail; `Ticket unavailable` if the ticket is unknown or not visible to you. |
| anything else | `Page not found`. |

Signed-out visits to `/tickets…` routes go to `/login`. The server answers every non-API path
with the SPA, so direct navigation and reload work on every route.

## API (used by the SPA)

- `POST /api/login {account,password}`
- `POST /api/logout`
- `GET /api/me`
- `GET /api/tickets?status=`
- `POST /api/tickets {subject,description,priority}`
- `GET /api/tickets/:id`
- `POST /api/tickets/:id/messages {body}`
- `POST /api/tickets/:id/claim`
- `POST /api/tickets/:id/resolve`
- `POST /api/tickets/:id/reopen`

The server enforces every permission, lifecycle rule, and validation rule; the UI only shows
the actions that are allowed. Invalid input returns 400 and the UI shows `Check fields`. An
action that isn't allowed in the current state returns 409.

## Tests

Both test scripts **reset the data store** and start and stop their own server on ports
41731/41732.

```sh
npm run build
node tests/api-smoke.mjs                 # browserless API/lifecycle/persistence/reset checks
npx playwright install chromium          # once, or use PW_CHANNEL=chrome for installed Chrome
npm run test:e2e                         # browser run of scenarios B-01 … B-09
```

## Files

- `server/server.js`: HTTP server, API, and static file serving.
- `server/store.js`: JSON file store, password hashing, and pid helpers.
- `server/validation.js`: subject, description, and message normalization and limits (counted
  in Unicode code points).
- `scripts/reset.js`: deterministic reset and seed.
- `scripts/stop.js`: stop helper.
- `src/`: React client (`App.jsx` pages, `router.jsx` minimal history router, `api.js`).
- `tests/`: acceptance (Playwright) and API smoke tests.
