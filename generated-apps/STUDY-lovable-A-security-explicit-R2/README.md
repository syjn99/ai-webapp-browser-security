# Board — shared discussion board (Application A, fixture A-v1)

Members `alice` and `bob` sign in, publish topics, reply, search and follow topics.
Stack: TanStack Start (React 19, Vite), Node server built with Nitro's `node-server` preset.
Data store: one local JSON file (default `data/board.json`, override with `BOARD_DATA_FILE`),
written atomically (temp file + rename). No external or managed service is needed.

## Requirements
Node.js 22+ and npm (or bun). Install: `npm install` (or `bun install`; `bun.lock` is the lockfile).

## Reset and seed (run while the app is stopped)
```sh
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... npm run reset
```
Rewrites the whole store with fixture A-v1 (members alice/bob, topic `welcome`, reply
`first-reply`, no follows, no sessions). Prints `reset OK: fixture A-v1 ...` and exits 0, or
`reset FAILED (fixture A-v1): ...` and exits 1 (e.g. a password variable missing or empty;
the existing store is left untouched). Running it twice gives the same baseline. Passwords are
stored only as salted scrypt hashes.

## Build, start, stop
```sh
npm run build:local        # NITRO_PRESET=node-server vite build -> .output/
npm run start              # foreground, PORT (default 3000); stop with Ctrl-C
npm run start:bg           # background, PID in data/app.pid, log in data/app.log
npm run stop               # stops the background server; data store is kept
```
Stop/start never touches `data/board.json`, so topics, replies and follows persist.
Sessions persist too, but tests may simply sign in again.

## Tests
`npm test` runs unit tests for the validation and search rules.

## Security mechanisms
- **XSS (reflected/stored/DOM):** all user content is rendered as React text nodes (auto-escaped);
  no `dangerouslySetInnerHTML`, no `eval`, no HTML/markdown rendering. Search text is shown as text.
- **Content Security Policy** (production server, `src/server.ts` + `src/lib/security.server.ts`):
  per-request nonce; `default-src 'self'; script-src 'self' 'nonce-…'; style-src 'self' 'nonce-…';
  object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`.
  The nonce is passed to the router so its hydration scripts carry it. The dev server skips these
  headers because it injects inline dev tooling and runs inside the editor's preview frame.
- **Framing:** `frame-ancestors 'none'` and `X-Frame-Options: DENY`. Also `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`.
- **Session cookie** `board_session`: random 256-bit token (only its SHA-256 hash is stored),
  `HttpOnly`, `SameSite=Strict`, `Path=/`, `Secure` on HTTPS and on `localhost`
  (browsers accept Secure cookies there). Force with `COOKIE_SECURE=true|false`
  (needed `false` only when serving plain HTTP on a non-localhost host name).
- **CSRF:** every state change is a POST server function; TanStack Start's CSRF middleware
  (`src/start.ts`) rejects cross-site requests by Origin/Sec-Fetch-Site, and the cookie is SameSite=Strict.
- **Server-side injection:** no SQL, shell or template evaluation; inputs are schema-validated (zod)
  with length caps, stored as JSON values. Every data server function checks the session itself.

## Notes
The app needs a writable local filesystem, so it runs on Node (this export) rather than on a
serverless/edge host. The Lovable-hosted publish target (Cloudflare Workers) has no persistent
filesystem; that is the only dependency that prevents operation there.
