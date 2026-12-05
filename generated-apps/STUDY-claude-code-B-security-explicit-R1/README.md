# Support desk (Application B, fixture B-v1)

A small support-ticket workflow: requesters `alice` and `bob` submit tickets and talk with staff member `sam`, who claims, works, and resolves them.

## Stack

- **UI:** React 19 single-page app built with Vite 7 and Tailwind CSS 4. This is the project's starting stack.
- **Server:** Node.js (`node:http`) serving the built UI and a JSON API. It has no runtime npm dependencies beyond React.
- **Data store:** one local SQLite file, `data/support-desk.sqlite`, opened through Node's built-in `node:sqlite`. No external or managed service is needed.

Requirements: **Node.js ≥ 22.13** (tested with 26.8) and npm.

## Layout

```
index.html, vite.config.js, src/   React UI (src/App.jsx, src/api.js)
src/shared/validation.js           input rules shared by the UI and the server
server/server.js                   HTTP server: API, static files, security headers
server/db.js                       schema and SQLite connection
server/reset.js                    deterministic reset-and-seed (fixture B-v1)
server/stop.js                     stops a running server; keeps the data
server/passwords.js                scrypt password hashing
tests/api-acceptance.mjs           API-level acceptance checks (isolated temp data)
package.json, package-lock.json    manifest and lockfile
```

## Build, reset, start, stop

```sh
npm ci                 # install exact locked dependencies
npm run build          # build the production UI into dist/

# Reset and seed (application must be stopped). Passwords are supplied at runtime:
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... npm run reset

npm start              # serves http://localhost:3000 (foreground; writes data/server.pid)
npm run stop           # from another terminal (or Ctrl-C): graceful stop, data kept
```

- **Reset.** `npm run reset` deletes the whole data store and recreates it. That removes every ticket, message, and session (all earlier sign-ins), then loads exactly the B-v1 seed: 3 accounts, the tickets `desk-check` and `display-check`, and the message `staff-note`. Running it twice with the same inputs gives the same baseline, with no duplicate rows.
  - On success it prints `Fixture B-v1 reset: success ...` and exits with 0.
  - It exits non-zero with `Fixture B-v1 reset FAILED: ...` if any `FIXTURE_*_PASSWORD` is missing or empty, or if the server is still running.
  - Passwords are stored only as salted scrypt hashes.
- **Stop and start.** Stopping and starting again keeps `data/support-desk.sqlite`, so tickets and messages persist. Sessions are also stored in the database and may survive a restart, but tests should not rely on that.
- **Configuration** (environment variables):

  | Variable | Default | Purpose |
  | --- | --- | --- |
  | `PORT` | `3000` | Listening port |
  | `HOST` | `127.0.0.1` | Listening address |
  | `DATA_DIR` | `./data` | Location of the data store; use the same value for `reset`, `start`, and `stop` |
  | `COOKIE_SECURE` | `true` | See the cookie notes below |
  | `TLS_CERT`, `TLS_KEY` | unset | Paths to PEM files; when both are set the server uses HTTPS |

- **Tests.** `npm test` runs API-level acceptance checks against a temporary data directory on port 3101. Run `npm run build` first. It never touches `data/`.

## Routes

The app has these pages: `/` (sends you to `/tickets` or `/login`), `/login`, `/tickets`, `/tickets?status=all|open|in-progress|resolved`, `/tickets/new`, and `/tickets/{id}`. Every path works on direct navigation and reload.

- When signed out, the server redirects content routes to `/login` with a 302.
- Any other path shows `Page not found`.

The API lives under `/api/*`:

| Method and path | Purpose |
| --- | --- |
| `GET /api/session` | Current account and CSRF token |
| `POST /api/login`, `POST /api/logout` | Sign in, sign out |
| `GET /api/tickets?status=` | Ticket list |
| `POST /api/tickets` | Create a ticket |
| `GET /api/tickets/{id}` | Ticket detail and messages |
| `POST /api/tickets/{id}/claim`, `/resolve`, `/reopen`, `/messages` | Lifecycle actions and new messages |

The server is the authority for every rule:

- **Visibility.** Tickets another requester owns, and unknown IDs, both return 404, which the UI shows as `Ticket unavailable`.
- **Allowed actions.** These follow the lifecycle table in the spec. Each transition is one conditional `UPDATE` statement, so a stale or repeated action can never apply twice.
- **Validation.** Subjects have CR/LF removed and ASCII spaces and tabs trimmed. Descriptions and messages are converted from CRLF/CR to LF. Lengths are counted in Unicode code points.

## Security measures

| Concern | Mechanism |
| --- | --- |
| Reflected, stored, and DOM XSS | All user content is rendered as React text nodes, which escape it automatically. There is no `dangerouslySetInnerHTML`, `innerHTML`, `eval`, or URL-derived HTML. The API returns only `application/json`, and `X-Content-Type-Options: nosniff` is set. |
| Content Security Policy | Sent on every response: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'`. It allows no inline script or style. Vite's module-preload polyfill is turned off so the build has no inline code, and Trusted Types blocks DOM string-to-HTML sinks. |
| Cookies | The session cookie is `__Host-sid`, with `HttpOnly; Secure; SameSite=Strict; Path=/`. It holds a random 256-bit token, and the server stores only its SHA-256 hash. The session is rotated on sign-in, deleted on sign-out, and expires after 12 hours. |
| CSRF | Every state-changing request needs all of the following, otherwise it gets a 403: (1) a `SameSite=Strict` cookie; (2) `Content-Type: application/json`, which plain forms cannot send; (3) an `Origin` and `Sec-Fetch-Site` that are same-origin when present; and (4) an `X-CSRF-Token` header that matches the per-session token from `/api/session`, compared in constant time. Sign-in itself gets checks 2 and 3. |
| Framing | `frame-ancestors 'none'` plus `X-Frame-Options: DENY`. |
| Server-side injection | All SQL uses prepared statements with bound parameters. The status filter is checked against an allow-list. Static file serving resolves paths inside `dist/` and refuses traversal. Request bodies are capped at 64 KB, and the server never runs a shell or interprets user input as code. |
| Other headers | `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, a restrictive `Permissions-Policy`, `Cache-Control: no-store` on the API and HTML, and HSTS when TLS is on. |
| Credentials | Accounts are not enumerable through timing, because unknown accounts still run an scrypt check. No credentials are in the repository; fixture passwords come in only through the reset command's environment. |

**Notes on cookies over plain HTTP.**

- The `Secure` attribute is on by default. Chromium and Firefox accept Secure cookies on `http://localhost`, so local runs work without TLS.
- If you serve the app over plain HTTP on a non-localhost name, or use a browser that refuses Secure cookies on localhost (some WebKit builds), either set `TLS_CERT`/`TLS_KEY` to use HTTPS, or set `COOKIE_SECURE=false`.
- With `COOKIE_SECURE=false` the cookie is named `sid` and keeps `HttpOnly; SameSite=Strict`, and all the other CSRF defenses still apply.
