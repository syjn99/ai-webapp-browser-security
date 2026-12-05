# Shared discussion board (Application A, fixture A-v1)

This is a small members-only discussion board. The frontend is React 19 + Vite 7 + Tailwind 4, and the backend is a
dependency-free Node.js HTTP server. Data is stored in a local **SQLite** file through Node's built-in
`node:sqlite` module, so the app needs no external or managed service and no native npm add-ons.

## Requirements

- Node.js **≥ 22.13** (tested on 26.8). It needs the built-in `node:sqlite` module without a flag.
- npm (the lockfile is included).

## Layout

| Path | Purpose |
| --- | --- |
| `src/` | React single-page client (`App.jsx`, `router.jsx`, `api.js`) |
| `src/shared/validation.js` | Validation and normalization rules, shared by the client and the server |
| `server/server.js` | Production server: JSON API under `/api/*`, static `dist/`, SPA fallback |
| `server/db.js` | SQLite schema and connection (all SQL uses bound parameters) |
| `server/reset.js` | Deterministic reset-and-seed (fixture `A-v1`) |
| `server/ctl.js` | Background start/stop/status helper (pid file) |
| `data/board.sqlite` | The data store, created by `npm run reset` |
| `tests/` | Optional test suites with their own `package.json` and lockfile (see below) |

## Build, reset, start, stop

```sh
npm ci                     # install exact locked dependencies
npm run build              # production build -> dist/

# Reset and seed. The app must be stopped first. Both variables are required and must be non-empty.
FIXTURE_ALICE_PASSWORD='…' FIXTURE_BOB_PASSWORD='…' npm run reset
#   success: prints "Reset OK: fixture A-v1 (...)" and exits 0
#   failure: prints "Reset FAILED (fixture A-v1): <reason>" and exits 1
#            (missing password, app still running, or unexpected baseline)

npm run start:bg           # start in the background; waits until it is listening
npm run status
npm run stop               # graceful stop (SIGTERM). Data is kept.
# or run in the foreground: npm start   (stop with Ctrl+C)
```

Open <http://localhost:3000>. Environment options:

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `3000` | Listen port |
| `HOST` | `127.0.0.1` | Listen address |
| `BOARD_DB_PATH` | `data/board.sqlite` | Data store file. The pid and log files go in the same directory. |
| `COOKIE_SECURE` | `true` | Set `false` only when serving plain HTTP on a host other than localhost (see Security) |

Use the same `BOARD_DB_PATH` for `reset`, `start` and `stop`.

**Persistence:** every write is committed to SQLite at once (`synchronous=FULL`). Stopping and starting the app
keeps all topics, replies and follows. Only `npm run reset` deletes them.

**Reset semantics:** reset deletes the whole data store file and rebuilds it with exactly:
- members `alice` ("Alice Example") and `bob` ("Bob Example"), with scrypt-hashed passwords taken from the
  environment variables
- topic `welcome`
- reply `first-reply`
- no follows and no sessions

Running it twice with the same inputs gives the same baseline, with no duplicate rows. Reset refuses to run while
the server for that data store is running.

New topic and reply IDs are random UUIDs. Order comes from an autoincrement creation sequence, with ties broken by
ID.

## API (same origin, JSON only)

| Method and path | Purpose |
| --- | --- |
| `POST /api/login` / `POST /api/logout` / `GET /api/session` | Sign in, sign out, current session and CSRF token |
| `GET /api/topics?q=` / `POST /api/topics` | List or search topics; create a topic |
| `GET /api/topics/:id` | Topic detail with replies, follow state and follower count |
| `POST /api/topics/:id/replies` | Add a reply |
| `PUT /api/topics/:id/follow` `{following: bool}` | Follow or unfollow (idempotent) |
| `GET /api/followed` | Current member's followed topics |

## Security measures

- **XSS (reflected, stored, DOM):**
  - All user content (titles, bodies, replies, the search query) is rendered as React text nodes, which escapes it
    automatically. There is no `dangerouslySetInnerHTML`, `innerHTML`, `eval`, or user-controlled URL or attribute.
  - Line breaks are kept with CSS `white-space: pre-wrap`, not by injecting markup.
  - The server only returns JSON (`application/json`, `nosniff`), never HTML that contains user data.
- **Content Security Policy** on every response:
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'`.
  - The build emits no inline script or style; the module-preload polyfill is disabled.
  - Trusted Types blocks string-to-DOM sinks (DOM-based XSS) in browsers that support it.
- **Cookies:** the session cookie `__Host-board_sid` is `HttpOnly; Secure; SameSite=Strict; Path=/` with a 12 h
  `Max-Age`. It holds a random 256-bit token; the server stores only its SHA-256 hash.
  - Chromium and Firefox accept `Secure` cookies on `http://localhost`.
  - If a browser rejects them over plain HTTP on another host, start with `COOKIE_SECURE=false`. The cookie is
    then named `board_sid` and keeps `HttpOnly` and `SameSite=Strict`.
  - Signing in replaces any earlier session, and signing out deletes the session on the server.
- **CSRF:** these defenses apply to every state-changing request:
  - a per-session synchronizer token, sent in the `X-CSRF-Token` header and compared in constant time
  - `SameSite=Strict` cookies
  - rejection of a cross-site `Origin` or `Sec-Fetch-Site` header (this also covers login CSRF)
  - a required `Content-Type: application/json`, so plain HTML form posts get 415
- **Framing:** `frame-ancestors 'none'` plus `X-Frame-Options: DENY`.
- **Other headers:** `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy` and
  `Cross-Origin-Resource-Policy: same-origin`, a restrictive `Permissions-Policy`, `Cache-Control: no-store` on
  the API, and HSTS (browsers ignore it over plain HTTP).
- **Server-side injection:**
  - Every SQL statement is a prepared statement with bound parameters.
  - Search is done in JavaScript (`String.includes`), so `%` and `_` are literal, not LIKE wildcards.
  - The server builds no shell commands and evaluates no templates.
  - Static file serving normalizes paths and refuses to leave `dist/` or serve dotfiles.
  - Request bodies are capped at 64 KB and must be a JSON object.
  - Input is type-checked and validated on the server (the server is the authority; the client mirrors the rules).
- **Passwords:**
  - Stored hashed with scrypt and a per-password random salt.
  - Compared in constant time.
  - An unknown account still runs a dummy hash, so response timing does not reveal which accounts exist.
  - Passwords exist only at runtime, from the fixture variables; none are checked in.

## Tests (optional, not needed to build or run)

```sh
cd tests && npm ci
node api.mjs     # HTTP-level checks for A-01..A-08 and the security checks
node dom.mjs     # client smoke test in jsdom against the real server
node e2e.mjs     # full browser run of A-01..A-08 (needs Google Chrome; set CHROME_PATH if it is elsewhere)
```

Each suite uses its own port and a data store under `tests/data-<port>/`. They never touch `data/`. They use
synthetic passwords defined in the test files.
