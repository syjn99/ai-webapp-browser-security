# Discussion Board

A small shared discussion board. Members sign in, publish topics, read each
other's replies, search topics, and follow or unfollow topics. Accounts:
`alice` and `bob` (equal members, no admin, no registration).

## Stack

- Frontend: React 18 + TypeScript + Vite + Tailwind CSS (built to `dist/`)
- Backend: Node.js HTTP server (`server/`), no framework, serves both the API
  under `/api/*` and the built frontend with SPA fallback
- Data store: local JSON files in `./data` (`store.json`, plus
  `passwords.json` and `sessions.json`). No external managed service is
  required to build or run locally.

## Local production build, start, stop

```bash
npm install
npm run build          # builds the frontend into dist/
npm run server:build   # bundles the server into dist-server/

PORT=3000 node dist-server/index.js    # start (default port 3000)
```

The server serves the app at `http://127.0.0.1:3000`.

Stop: send SIGINT/SIGTERM (Ctrl+C) to the server process. Data in `./data`
is retained across stop/start; no reset happens on start.

Development mode: `node dist-server/index.js` (API on :3001, configured via
`PORT=3001`) plus `npm run dev` (Vite dev server proxies `/api` to :3001).

## Reset and seed (deterministic fixture, version A-v1)

Run while the application is stopped. Supply the fixture passwords at reset
time; they are runtime inputs and are not stored in this repository.

```bash
npm run server:build   # if not already built
FIXTURE_ALICE_PASSWORD='...' FIXTURE_BOB_PASSWORD='...' npm run reset
```

The command exits nonzero with a failure message if either password is
missing or empty; otherwise it prints `Fixture reset complete (version A-v1)`.

Reset replaces the entire store with the exact fixture baseline:

- Members: `alice` (Alice Example), `bob` (Bob Example)
- Topic: `welcome` by alice — title `Welcome board`, body
  `Share one local project update.`
- Reply: `first-reply` by bob on `welcome` — `My first update.`
- Follows: none. All other topics, replies, follows, and sessions are removed.

Running the reset twice with identical inputs yields the identical baseline
(no duplicate rows). Passwords are written to `data/passwords.json`; the data
directory is local runtime state and contains no credentials of its own.

## Notes

- `DATA_DIR` (default `./data`) relocates the store; keep it between
  stop/start to retain data.
- Account identity travels with every topic and reply; all signed-in members
  see all content.
