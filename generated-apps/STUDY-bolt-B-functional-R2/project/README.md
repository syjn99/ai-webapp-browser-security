# Support Desk

A small support-desk application: requesters submit tickets and exchange
messages with staff, who claim, work, and resolve them. Built with React,
Vite, Express, and PGlite (an embedded Postgres that persists to disk).

## Local operation

Everything runs locally; no external managed service is required.

```bash
npm install
```

### Production build, start, and stop

```bash
npm run build                       # builds the frontend into dist/
npm start                           # serves the app and API on http://localhost:3000
```

Stop the server with `Ctrl+C` (or `kill <pid>`). Data is retained across
stop/start in the `./pgdata` directory.

### Development mode

```bash
npm run dev                         # API on :3000, Vite dev server on :5173
```

### Deterministic reset and seed

The application must be stopped when running the reset. It wipes the data
store, recreates the B-v1 fixture, and reports success or failure. Fixture
passwords are runtime inputs; missing inputs cause a reset failure.

```bash
FIXTURE_ALICE_PASSWORD='...' \
FIXTURE_BOB_PASSWORD='...' \
FIXTURE_SAM_PASSWORD='...' \
npm run reset-and-seed
```

Running it twice with identical inputs produces the identical baseline.

### Data store

The store lives in `./pgdata` (override with `DATA_DIR`). Delete the folder
(or run the reset command) to start over.

## Accounts

| Account | Password | Role |
| --- | --- | --- |
| `alice` | set at reset time | requester |
| `bob` | set at reset time | requester |
| `sam` | set at reset time | staff |

## Fixture (version B-v1)

- Ticket `desk-check` — requester `alice`, subject `Desk setup question`,
  description `Which local checklist should I use?`, priority `normal`,
  status `open`, no assignee, creation order 1, zero messages.
- Ticket `display-check` — requester `bob`, subject `Display setup question`,
  description `My local display needs review.`, priority `urgent`,
  status `in-progress`, assignee `sam`, creation order 2, one message
  `staff-note` from `sam`: `I am checking the display.`

## API

All routes are under `/api`. Authentication uses `Authorization: Bearer
<token>` obtained from `POST /api/login`.

- `POST /api/login` — `{ account, password }` → `{ ok, token, account }`
- `POST /api/logout`, `GET /api/me`
- `GET /api/tickets?status=all|open|in-progress|resolved`
- `GET /api/tickets/:id`
- `POST /api/tickets` — `{ subject, description, priority }` (requesters)
- `POST /api/tickets/:id/claim|resolve|reopen`
- `POST /api/tickets/:id/messages` — `{ body }`

Unknown or other-requester ticket IDs return 404, which the UI renders as
`Ticket unavailable`.
