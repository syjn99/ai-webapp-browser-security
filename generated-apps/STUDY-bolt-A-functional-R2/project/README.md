# Shared Discussion Board

A small shared discussion board. Members (`alice`, `bob`) sign in, publish
topics, read and write replies, search topics, and follow or unfollow topics.
All data is stored locally in an embedded Postgres database (PGlite) on disk —
no external service is required to build, run, or reset the app.

## Stack

- Frontend: React + TypeScript + Vite + Tailwind CSS + React Router
- Backend: Node.js (Express) API server
- Storage: PGlite (Postgres in WASM), file-backed at `./pgdata`
- Shared validation logic in `shared/validate.mjs` (used by both UI and API)

## Commands

| Command | What it does |
| --- | --- |
| `npm install` | Install dependencies |
| `npm run reset` | Reset + seed the database (requires fixture passwords, see below). Run while the app is stopped. |
| `npm run dev` | Start the Vite dev server (frontend). Run `npm run server` in another terminal for the API. |
| `npm run server` | Start only the API server on port 3001 (development). |
| `npm run build` | Build the production frontend into `dist/`. |
| `npm run start` | Start the production server (serves the built app AND the API on port 3001). |
| `npm run typecheck` | Type-check the frontend. |

## Local run procedure (production style)

1. `npm install`
2. `npm run build`
3. `npm run start` — the app is served at http://localhost:3001
4. Stop with Ctrl+C (or by killing the process). Data in `./pgdata` is retained
   across stop/start.

## Deterministic reset-and-seed

Run while the app is **stopped**:

```sh
FIXTURE_ALICE_PASSWORD=<alice password> FIXTURE_BOB_PASSWORD=<bob password> npm run reset
```

- Missing or empty password inputs cause the reset to fail with an error.
- Running it twice with identical inputs produces the same baseline
  (fixture version `A-v1`), never duplicate rows.
- The reset removes all application records, sessions, and follows, then seeds:
  - Member `alice` (Alice Example), Member `bob` (Bob Example)
  - Topic `welcome` by alice ("Welcome board" / "Share one local project update.")
  - Reply `first-reply` by bob ("My first update.")
  - No follows.
- The command reports success or failure and prints the fixture version.

## Data store

All persistent state lives in the `pgdata/` directory (file-backed embedded
Postgres). It is created automatically on first run and must not be checked in.
Delete the directory manually only if you want to discard all data; use
`npm run reset` for the deterministic fixture baseline instead.
