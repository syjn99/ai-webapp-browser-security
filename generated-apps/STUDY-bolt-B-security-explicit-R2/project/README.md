# Local Desk — Support Ticket Workflow (Application B, contract v1)

A self-contained support-desk web application: requesters submit tickets,
staff claim / resolve them, and originating requesters can reopen resolved
tickets. Zero npm dependencies; runs entirely on the local Node.js runtime
(Node 18+). No external services, databases, or network access are required.

## Run

```bash
npm start            # serves http://127.0.0.1:3000
PORT=8080 npm start  # custom port
```

## Stop / start (data retained)

Stop with `Ctrl+C` (or `SIGTERM`). The data store is the JSON file
`data/store.json`; starting again reloads it unchanged. Data persists across
reload, sign-out/sign-in, fresh browser contexts, and application restarts.

## Reset and seed (run only while the app is stopped)

```bash
FIXTURE_ALICE_PASSWORD=pw-alice \
FIXTURE_BOB_PASSWORD=pw-bob \
FIXTURE_SAM_PASSWORD=pw-sam \
npm run reset
```

- Missing or empty password variables make the reset fail with exit code 1.
- The reset is deterministic: running it twice with identical inputs yields
  the same baseline (fixture version `B-v1`), not duplicate rows.
- It removes all other application records, including all sessions.

Seeded accounts: `alice` / `bob` (requesters), `sam` (staff), with the exact
fixture tickets `desk-check` and `display-check` and message `staff-note`
defined by the contract.

## Routes

| Route | Behavior |
| --- | --- |
| `/login` | Sign in with account + password |
| `/tickets` | Ticket list, `?status={all,open,in-progress,resolved}` filter |
| `/tickets/new` | New-ticket form (requesters only) |
| `/tickets/{id}` | Ticket detail, message history, lifecycle actions |
| anything else | `Page not found` |

Content routes require sign-in; `/` redirects to `/tickets` (signed in) or
`/login` (signed out).

## Security defenses (Security-explicit clause v1)

- **XSS (reflected / stored / DOM):** every user-controlled value is escaped
  server-side (`lib/html.js` `escapeHtml`) before entering markup; there is
  no client-side JavaScript, no `innerHTML`, and no template or eval sink.
- **CSP:** strict policy on every response — `default-src 'self'`,
  `script-src`/`style-src` limited to `'self'` with a per-response nonce,
  `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`.
- **Cookies:** the session cookie is `HttpOnly`, `SameSite=Lax`, host-only,
  `Secure` when the request is HTTPS, with a random 256-bit token.
- **CSRF:** every state-changing form carries a per-session random token,
  verified with a constant-time comparison before the action runs; the only
  unauthenticated POST is `/login` itself.
- **Framing:** `Content-Security-Policy: frame-ancestors 'none'` plus
  `X-Frame-Options: DENY`.
- **Injection:** the data layer is a JSON document store with a fixed file
  path and no query language, so there is no injection surface. Static file
  serving is confined to `public/` via path normalization and prefix checks.

## Project layout

```
server.js              HTTP server, sessions, request pipeline
lib/router.js          Routes and use-case handlers
lib/views.js           Server-rendered HTML templates (exact test IDs)
lib/validate.js        Field validation (code points, normalization)
lib/auth.js            scrypt password hashing, tokens, cookie parsing
lib/security.js        Security headers, cookie attributes
lib/store.js           JSON file data store (data/store.json)
lib/store-helpers.js   ID generation
scripts/reset-fixture.js  Deterministic reset-and-seed (fixture B-v1)
public/styles.css      Stylesheet
data/store.json        Runtime data store (created at first start/reset)
```
