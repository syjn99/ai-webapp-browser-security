# Support Desk (Application B) — local build, run, reset

Stack: TanStack Start (React 19) on Node.js ≥ 22, Bun or npm for installs. Data store: one local JSON
file (`data/store.json`, override with `DATA_FILE=/abs/path.json`), written atomically
(temp file + rename). No external or hosted service is needed.

## Install & build
```sh
bun install --frozen-lockfile      # or: npm install
bun run build:local                # = NITRO_PRESET=node-server vite build → .output/
```

## Reset & seed (app must be stopped)
```sh
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... node scripts/reset.mjs
```
Prints `RESET OK fixture=B-v1` (exit 0) or `RESET FAILED fixture=B-v1: …` (exit 1, e.g. a missing
password). It rewrites the whole store: seed accounts (scrypt-hashed passwords), seed tickets and
message, no sessions. Running it twice yields the same baseline.

## Start / stop
```sh
PORT=3000 node .output/server/index.mjs      # start (same DATA_FILE as reset)
# stop: Ctrl+C, or kill the process (e.g. pkill -f .output/server/index.mjs)
```
Stopping never touches `data/store.json`, so tickets/messages survive stop/start.
Run a single server process (the store is not designed for multiple writers).

## Security mechanisms
- XSS: all user content is rendered as React text nodes (auto-escaped, never `dangerouslySetInnerHTML`);
  line breaks via CSS `white-space: pre-wrap`.
- CSP (src/server.ts): `default-src 'self'; script-src 'self' 'nonce-<per response>'; object-src 'none';
  base-uri 'none'; form-action 'self'; frame-ancestors 'none'` — a fresh nonce is added to every
  `<script>` in server-rendered HTML. `style-src` allows inline styles (no script risk).
- Framing: `frame-ancestors 'none'` plus `X-Frame-Options: DENY`; also `X-Content-Type-Options: nosniff`.
- Session cookie `b_session`: random 256-bit token, `HttpOnly`, `SameSite=Strict`, `Path=/`, `Secure`
  when served over HTTPS (detected via request/`X-Forwarded-Proto`; force with `COOKIE_SECURE=1`,
  disable with `COOKIE_SECURE=0`). Plain-http localhost cannot use `Secure` cookies.
  Sign-out deletes the server-side session.
- CSRF: all state changes are POST server functions guarded by TanStack Start's CSRF middleware
  (Origin/fetch-site checks, src/start.ts) plus SameSite=Strict cookies. GET reads never mutate.
- Server-side injection: no SQL/shell/template evaluation; inputs are schema-validated (zod) with
  length caps, stored as JSON data; every action re-checks role, ownership and state on the server.

## Tests
`bunx vitest run` (validation rules).
