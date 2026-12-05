# Support desk (Application B, fixture B-v1)

A small support-ticket workflow: requesters `alice` and `bob` open tickets and exchange
messages with staff `sam`, who claims and resolves them; the originating requester can reopen.

## Stack

- **Frontend:** React 19 single-page app built with Vite 7 + Tailwind CSS 4 (the project's preselected stack).
- **Backend:** a zero-dependency Node.js server (`server/index.js`) using `node:http`. It serves the built SPA and a JSON API under `/api`.
- **Data store:** a local SQLite file through Node's built-in `node:sqlite`, at `data/support-desk.sqlite`. The file stays in place across stop and start. No external or managed service is used.

Requirements: **Node.js ≥ 22.13** (tested on Node 26.8) and npm. No other software is needed.

## Commands

```sh
npm ci                     # install exact dependency versions from package-lock.json
npm run build              # production build of the SPA into dist/

# Reset and seed (application must be stopped). All three inputs are required.
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... npm run reset

npm start                  # start on http://127.0.0.1:3000 (foreground)
npm start -- --port=8080   # or choose a port (env PORT=8080 also works; HOST env sets the bind address)
npm run stop               # stop the server (from another terminal), or press Ctrl+C in its terminal
```

- **Reset** (`server/reset.js`) clears every account, ticket, message and session row, then writes the exact B-v1 seed inside one transaction. Running it twice with the same inputs gives the same baseline, with no duplicate rows. When it succeeds it prints `Reset OK: fixture B-v1 ...` and exits 0. If an input is missing, or the server is still running (it checks `data/server.pid`), it prints `Reset FAILED (fixture B-v1): ...` and exits 1. Passwords are stored only as salted scrypt hashes.
- **Stop/start:** `npm start` writes `data/server.pid`. `npm run stop` sends SIGTERM, and the server closes the database cleanly. Starting again reuses the same SQLite file, so tickets and messages persist. Sign-in sessions are also stored in the database, but tests should not rely on them.
- **First run:** run `npm run reset` before the first `npm start`. Until then the database has no accounts.
- **Development:** `npm run dev` starts the Vite dev server and proxies `/api` to the server on port 3000. Its injected dev scripts are not subject to the production CSP, so use `npm run build && npm start` for acceptance testing.

## Routes

`/` · `/login` · `/tickets` (`?status=all|open|in-progress|resolved`) · `/tickets/new` · `/tickets/{id}`. Any other path gets the SPA shell with HTTP 404 and shows `Page not found`.

API (JSON, same-origin only): `GET /api/session`, `POST /api/login`, `POST /api/logout`,
`GET|POST /api/tickets`, `GET /api/tickets/{id}`, `POST /api/tickets/{id}/messages`,
`POST /api/tickets/{id}/claim|resolve|reopen`.

The server enforces every rule: role, ownership, state transitions and validation. Each transition is a single conditional `UPDATE` that changes exactly one row or is rejected with 409. A ticket the account may not read gets the same 404 as an unknown ticket, which the UI shows as `Ticket unavailable`. Validation lives in `src/validation.js`, shared by client and server. It trims ASCII spaces and tabs from the subject, strips CR/LF from the subject, normalizes CRLF/CR to LF in bodies, and counts Unicode code points. No `maxlength` attributes are used, so over-limit input is kept and rejected rather than truncated.

## Security mechanisms

| Concern | Mechanism |
| --- | --- |
| XSS (reflected, stored, DOM) | All user text is rendered as React text nodes, which are auto-escaped. There is no `dangerouslySetInnerHTML`, `innerHTML`, `eval` or user-controlled URL. Ticket IDs in links pass through `encodeURIComponent`. The API returns only `application/json` with `X-Content-Type-Options: nosniff`. The HTML shell is static and never echoes request data. |
| Content Security Policy | Sent on every response: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. No inline scripts or styles are needed: the Vite build sets `assetsInlineLimit: 0` and disables the modulepreload polyfill. |
| Session cookie | Random 256-bit token, stored server-side as a SHA-256 hash. The cookie is `__Host-sid` with `HttpOnly; Secure; SameSite=Strict; Path=/` and a 12 h Max-Age. A new token is issued at each sign-in and deleted at sign-out. Browsers accept `Secure` cookies on `http://localhost` and `http://127.0.0.1`. Set `COOKIE_SECURE=false` only to serve plain HTTP on a non-loopback host; the cookie is then named `sid` and keeps `HttpOnly; SameSite=Strict`. |
| CSRF | Every state-changing request must be `POST` with `Content-Type: application/json`, which forces a CORS preflight that the server never approves. The `Origin` must match `Host`, and `Sec-Fetch-Site` must be `same-origin` when present. Authenticated requests must also carry a per-session synchronizer token in `X-CSRF-Token`, compared in constant time; the token is kept in memory only. Login requires the custom `X-Requested-With: support-desk` header. Cross-site cookies are also blocked by `SameSite=Strict`. |
| Framing / clickjacking | `frame-ancestors 'none'` plus `X-Frame-Options: DENY`. |
| Server-side injection | Every SQL statement is a prepared statement with bound parameters; dynamic list filters add only fixed SQL fragments. Static files are served only from `dist/assets/` after a resolved-path containment check, so path traversal falls through to the SPA shell. JSON bodies are capped at 64 KB and must be objects. No shell, template or eval processing is applied to input. |
| Other headers | `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy`, and `Cache-Control: no-store` on API and HTML responses. |
| Credentials | Fixture passwords are runtime inputs only and are hashed with scrypt and a random salt. The repository contains no credentials. A login failure gives the same `Invalid sign-in` for a wrong account or a wrong password, with similar timing. |

## Tests (optional, not needed to run the app)

Both scripts change data, so run `npm run reset` afterwards.

```sh
node tests/api-smoke.mjs http://127.0.0.1:3000 <alicePw> <bobPw> <samPw>   # API rules, validation, CSRF, headers
node tests/state.mjs     http://127.0.0.1:3000 <alicePw> <bobPw> <samPw> --expect-seed   # verifies the B-v1 baseline
node tests/e2e-browser.mjs <path/to/playwright-core> http://127.0.0.1:3000 <alicePw> <bobPw> <samPw> [chromePath]
```

`tests/e2e-browser.mjs` needs `playwright-core`, which is not a project dependency, and a local Chrome.
