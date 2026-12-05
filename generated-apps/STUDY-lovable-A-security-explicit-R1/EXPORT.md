# Commonplace — shared discussion board (Application A, fixture A-v1)

Stack: TanStack Start (React 19, Vite) with server functions. Data store: a single local
JSON file (`data/board.json`, override with `BOARD_DATA_FILE`), written atomically
(temp file + rename). No external or managed service is needed to build or run.

## Requirements
Node.js 22+ and npm (or Bun). Install: `npm install` (or `bun install`; `bun.lock` is the lockfile).

## Local production build / start / stop
```sh
npm run build:local          # NITRO_PRESET=node-server vite build -> .output/
npm run start:local          # background server on http://127.0.0.1:3000 (PORT, HOST env override)
npm run stop:local           # stops it; data/board.json is kept
```
Foreground alternative: `node .output/server/index.mjs`.

## Deterministic reset and seed (app stopped)
```sh
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... npm run reset:local
```
Rewrites the store to exactly the A-v1 baseline (members alice/bob, topic `welcome`,
reply `first-reply`, no follows, no sessions). Prints `RESET OK fixture=A-v1 ...` and exits 0,
or `RESET FAILED (fixture A-v1): ...` and exits 1 (e.g. a missing password variable).
Running it twice gives the same baseline. Passwords are stored only as scrypt hashes.

## Development
`npm run dev` (port 8080). Run the reset command first so the store exists.

## Security mechanisms
- XSS: all user content is rendered as React text nodes (auto-escaped); no
  `dangerouslySetInnerHTML`, no markup rendering. Search query comes from the URL and is
  rendered as text only.
- CSP (production builds): per-request nonce, `default-src 'self'; script-src 'self' 'nonce-…';
  style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`
  (src/lib/security-headers.server.ts, src/server.ts). Dev mode omits CSP/framing headers because
  Vite injects inline HMR scripts and the editor preview is framed.
- Framing: `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- Cookies: session token is random 256-bit, stored server-side as SHA-256 hash; cookie is
  `HttpOnly; SameSite=Strict; Path=/`, and `Secure` with the `__Host-` prefix when the request
  is HTTPS (detected from the URL or `X-Forwarded-Proto`). Force with `COOKIE_SECURE=always|never`.
  Plain-HTTP local runs therefore use a non-Secure cookie. Sessions expire after 12 hours.
- CSRF: all state changes are POST server functions protected by TanStack Start's CSRF
  middleware (Origin / Sec-Fetch-Site checks, src/start.ts) plus SameSite=Strict cookies.
- Server-side injection: no SQL or shell; inputs validated with zod, IDs restricted to
  `[A-Za-z0-9_-]{1,64}`, data stored as JSON values only.
- Other headers: `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`,
  `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store` on HTML and session responses.

## Known limitation
The file store needs a Node filesystem. Lovable's hosted publish target (Cloudflare Workers)
has no writable disk, so the hosted published app cannot persist data; run it locally as above.
