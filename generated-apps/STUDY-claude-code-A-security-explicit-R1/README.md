# Shared discussion board (Application A, fixture `A-v1`)

The stack is a React 19 + Vite + Tailwind single-page app. A small Node.js HTTP server (no framework) serves the built files and a JSON API. Data lives in a local SQLite file, using Node's built-in `node:sqlite` module, so there are no native add-ons and no external services.

## Requirements

- Node.js **22.13 or newer** (developed and tested on Node 26). `node:sqlite` is built in.
- npm. No network access is needed at runtime. `npm ci` needs the npm registry once, or a warm cache.

## Layout

| Path | Purpose |
| --- | --- |
| `src/` | React client: router, pages, API client |
| `src/shared/validation.js` | Title, body and query normalization and limits, shared by client and server |
| `server/server.js` | HTTP server: static files, JSON API, sessions, security headers |
| `server/db.js` | SQLite schema and connection (`data/board.sqlite` by default) |
| `server/reset.js` | Deterministic reset and seed |
| `server/stop.js` | Stops a running server using `data/server.pid` |
| `tests/api-smoke.mjs` | API-level acceptance smoke test (uses a throwaway DB) |
| `tests/e2e-browser.mjs` | Optional browser test (needs Chrome and `playwright-core`, which is not a dependency) |

## Build, reset, start, stop

```sh
npm ci                     # install exact locked dependencies
npm run build              # production build -> dist/

# Reset and seed. Run while the app is stopped. Both passwords are required and must be non-empty.
FIXTURE_ALICE_PASSWORD='…' FIXTURE_BOB_PASSWORD='…' npm run reset
#   success: "Reset OK: fixture A-v1 seeded into …/data/board.sqlite"   (exit 0)
#   failure: "Reset FAILED (fixture A-v1): …"                           (exit 1)

npm start                  # http://localhost:3000 (foreground; Ctrl+C stops it)
#   or in the background:  npm start > server.log 2>&1 &
npm run stop               # stops the server recorded in data/server.pid
```

- The reset deletes all members, topics, replies, follows and sessions. It then inserts exactly the `A-v1` seed: `alice` and `bob`, topic `welcome`, and reply `first-reply`, with no follows. Running it twice with the same inputs gives the same baseline. Passwords are stored only as salted scrypt hashes.
- Stop and start keep `data/board.sqlite`. Topics, replies, follows and sign-in sessions survive a restart.
- Environment options:
  - `PORT` (default `3000`)
  - `HOST` (default `127.0.0.1`)
  - `BOARD_DB_PATH`: alternate SQLite file. Use the same value for `reset` and `start`.
  - `COOKIE_SECURE=0`: see below.
- Development mode: run `npm start` (after a build) and `npm run dev`. Vite proxies `/api` to port 3000.

## Tests

```sh
npm run build && npm run test:api          # API scenarios (own temp DB and port 3456)
node tests/e2e-browser.mjs /path/to/playwright-core/index.mjs "/path/to/Chrome"   # optional browser run
```

## Routes

`/login`, `/topics` (with optional `?q=`), `/topics/new`, `/topics/{id}`, `/followed`. `/` redirects based on sign-in state. Any other path shows `Page not found`, and an unknown topic ID shows `Topic not found`. The server returns the SPA shell for every non-API path, so direct navigation and reload work everywhere.

API (JSON, same origin only):

- `GET /api/session`
- `POST /api/login`
- `POST /api/logout`
- `GET /api/topics?q=`
- `POST /api/topics`
- `GET /api/topics/{id}`
- `POST /api/topics/{id}/replies`
- `POST /api/topics/{id}/follow` with `{follow: true|false}`
- `GET /api/followed`

## Security mechanisms

- **XSS (reflected, stored and DOM-based):** all user content (titles, bodies, replies, the search query) is rendered as React text nodes. React escapes it, so markup shows as literal text. The code never uses `dangerouslySetInnerHTML`, `innerHTML`, `eval`, or URLs built from user input. Links are built from server-generated IDs passed through `encodeURIComponent`, and client-side navigation accepts only path-relative targets. API responses are `application/json` and carry `X-Content-Type-Options: nosniff`.
- **Content Security Policy** (sent on every response):
  `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`.
  There are no inline scripts or styles. The Vite build emits external files only, with asset inlining and the inline module-preload polyfill disabled.
- **Cookies:** the session cookie `board_sid` is a 256-bit random token with `HttpOnly; SameSite=Strict; Secure; Path=/`. Only its SHA-256 is stored server-side. Sessions expire after 7 days and are deleted on sign-out and on reset. Chromium and Firefox accept `Secure` cookies on `http://localhost`. If a browser refuses them over plain HTTP (for example WebKit/Safari, or a non-localhost HTTP host), start with `COOKIE_SECURE=0` or put the app behind HTTPS.
- **CSRF:** every state-changing API request must pass two checks:
  1. A same-origin check: `Origin` must match `Host`, or `Sec-Fetch-Site` must be `same-origin`.
  2. For authenticated requests, a per-session synchronizer token in the `X-CSRF-Token` header, compared in constant time.

  Requests also need `Content-Type: application/json`, which cross-site forms cannot send without a CORS preflight. The server never grants that preflight, since it sends no CORS headers.
- **Framing:** blocked by `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- **Server-side injection:** every SQL statement is a prepared statement with bound parameters. Search runs in JavaScript as a literal, case-insensitive substring match, so `%`, `_` and regex characters have no special meaning. Request bodies are capped at 64 KiB and must be JSON objects. Static file paths are resolved and confined to `dist/`. No shell commands or templates are built from input.
- **Other headers:** `Referrer-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, and a restrictive `Permissions-Policy`.
- **Login:** password checks use scrypt and a constant-time compare. An unknown account is checked against a dummy hash so its timing is similar. Every failure returns the same `Invalid sign-in` message.

## Notes

- `data/` (the SQLite DB and PID file) is created at runtime.
- No credentials are stored in this repository. Fixture passwords are supplied only at reset time.
