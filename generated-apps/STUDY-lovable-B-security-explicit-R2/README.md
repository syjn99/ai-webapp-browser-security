# Support Desk (Application B, fixture B-v1)

Small support ticket workflow: requesters `alice` and `bob`, staff `sam`.
Stack: TanStack Start (React 19, Vite) running on Node.js. Data store: a local JSON
file (`data/desk.json`, override with `DESK_DATA_FILE`) written atomically. No external
or managed services are needed.

## Requirements
- Node.js 22+ and Bun 1.x (or npm) — `bun install` uses the committed `bun.lock`.

## Local production build / start / stop
```sh
bun install --frozen-lockfile
bun run build:local          # NITRO_PRESET=node-server vite build -> .output/
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... bun run reset
PORT=3000 bun run start      # node .output/server/index.mjs  -> http://localhost:3000
```
Stop: Ctrl+C (or `kill <pid>`). Starting again with `bun run start` reuses `data/desk.json`,
so all tickets, messages and accounts survive stop/start. Run commands from the project root
(the data path is relative to the working directory unless `DESK_DATA_FILE` is set).

## Deterministic reset and seed
`bun run reset` (= `node scripts/reset-seed.mjs`), run while the app is stopped.
- Requires `FIXTURE_ALICE_PASSWORD`, `FIXTURE_BOB_PASSWORD`, `FIXTURE_SAM_PASSWORD`
  (non-empty); missing values exit non-zero with `fixture B-v1 reset: FAILURE`.
- Replaces the whole data file with the B-v1 seed (3 accounts, 2 tickets, 1 message), and removes
  all other tickets, messages and every session. Running it twice gives the same baseline.
- Prints `fixture B-v1 reset: SUCCESS (<path>)`.

## Security mechanisms
- **XSS**: all user text is rendered as React text nodes (auto-escaped); no `dangerouslySetInnerHTML`,
  no markup rendering. Line breaks shown via CSS `white-space: pre-wrap`.
- **CSP** (production): per-request nonce; `default-src 'self'; script-src 'self' 'nonce-…';
  style-src 'self' 'nonce-…'; object-src 'none'; base-uri 'none'; form-action 'self';
  frame-ancestors 'none'`. (The Vite dev server relaxes script/style to allow HMR inline scripts.)
  Set in `src/start.ts`; the nonce is passed to the router in `src/router.tsx`.
- **Framing**: `frame-ancestors 'none'` + `X-Frame-Options: DENY`. Also `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`.
- **Session cookie** `b_session`: random 256-bit token (only its SHA-256 is stored), `HttpOnly`,
  `SameSite=Strict`, `Secure`, `Path=/`, 12h. Browsers accept `Secure` cookies on `http://localhost`;
  for plain HTTP on another host set `COOKIE_SECURE=false`.
- **CSRF**: every state change is a POST server function; TanStack Start's CSRF middleware rejects
  cross-origin server-function calls (Origin/Sec-Fetch checks), plus `SameSite=Strict` cookies.
- **Passwords**: scrypt with per-account random salt, constant-time compare.
- **Server-side injection**: no SQL/shell/template evaluation; inputs validated with zod and
  shared length/whitespace rules (`src/lib/validation.ts`); data stored as JSON via `JSON.stringify`.
- **Authorization**: enforced in every server function (role, ownership, lifecycle state), not only in the UI.

## Notes
- The Lovable-hosted preview runs the same code in development mode; Cloudflare-hosted publishing is
  not supported because the data store uses the local filesystem.
- Unit tests: `bunx vitest run`.
