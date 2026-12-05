# Support Desk (Application B, contract v1, fixture B-v1)

A small support-ticket application built to the "Application B functional contract v1" and its security-explicit clause. Requesters (Alice, Bob) submit tickets and exchange messages with staff (Sam), who claims, works, and resolves tickets; the originating requester can reopen resolved tickets.

Fully local: the only runtime requirement is Node.js >= 22.5 (built-in `node:sqlite` provides the database; no external database or managed service is needed). The app has zero npm dependencies, so no install step is required.

## Run

```bash
npm start          # starts the server on http://127.0.0.1:3000
```

Environment variables (all optional): `PORT` (default 3000), `HOST` (default 127.0.0.1), `DATA_DIR` (default `./data`).

## Stop / start (data persists)

```bash
# stop: press Ctrl-C in the server terminal (or: kill <pid>)
# start again:
npm start
```

All tickets, messages, accounts, and sessions are retained across stop/start because the server writes to the SQLite database file at `DATA_DIR/app.db`. Nothing is stored in the browser.

## Reset and seed (fixture B-v1)

Run while the application is **stopped**. Passwords are supplied at reset time as environment variables; missing or empty values fail the reset.

```bash
FIXTURE_ALICE_PASSWORD='alice-pass-1' \
FIXTURE_BOB_PASSWORD='bob-pass-1' \
FIXTURE_SAM_PASSWORD='sam-pass-1' \
npm run reset
```

Output reports success or failure and the fixture version `B-v1`. Running the reset twice with identical inputs yields the identical baseline (accounts/tickets/messages are fully replaced, never duplicated). The reset removes all application records and prior sessions.

Fixture content after reset:

| Object | Values |
| --- | --- |
| Account | id `alice`, account `alice`, displayName `Alice Example`, role `requester` |
| Account | id `bob`, account `bob`, displayName `Bob Example`, role `requester` |
| Account | id `sam`, account `sam`, displayName `Sam Example`, role `staff` |
| Ticket | id `desk-check`, requester `alice`, subject `Desk setup question`, description `Which local checklist should I use?`, priority `normal`, status `open`, assignee none, order 1 |
| Ticket | id `display-check`, requester `bob`, subject `Display setup question`, description `My local display needs review.`, priority `urgent`, status `in-progress`, assignee `sam`, order 2 |
| Message | id `staff-note`, ticket `display-check`, author `sam`, body `I am checking the display.`, order 1 |

## Acceptance tests

With the server **stopped** (the suite starts its own isolated instance on port 3100 with a temporary data directory):

```bash
FIXTURE_ALICE_PASSWORD='alice-pass-1' \
FIXTURE_BOB_PASSWORD='bob-pass-1' \
FIXTURE_SAM_PASSWORD='sam-pass-1' \
npm test
```

The suite exercises scenarios B-01 through B-09 end to end over HTTP.

## Routes

`/login`, `/tickets` (`?status=all|open|in-progress|resolved`), `/tickets/new` (requesters), `/tickets/{id}`, `/logout`. Unknown paths show `Page not found`; forbidden ticket detail shows `Ticket unavailable`; staff visiting `/tickets/new` shows `Action unavailable`.

## Security mechanisms

- **CSP**: every response carries `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'` (plus fallback `X-Frame-Options: DENY`). No JavaScript is served at all; the app is fully server-rendered, so reflected/stored/DOM XSS is structurally prevented — all dynamic values are HTML-entity-escaped with a strict escaping helper (`src/views.js` `esc()`), body text renders in `<pre>` with `white-space: pre-wrap` (no markup interpretation).
- **Session cookies**: `HttpOnly; SameSite=Lax; Path=/; Max-Age=604800` (an opaque random 256-bit token; only its SHA-256 hash is stored server-side). The `Secure` attribute is added automatically when the request is HTTPS (via `x-forwarded-proto`), not on plain local HTTP where it would break sign-in.
- **CSRF**: every authenticated state-changing POST (create ticket, add message, claim, resolve, reopen, logout) requires a per-session CSRF token in a `_csrf` field; mismatch returns 403. The login POST is bound to a signed-in-state CSRF cookie (`bcsrf`, HttpOnly, SameSite=Lax) so login is also CSRF-checked.
- **Clickjacking**: `frame-ancestors 'none'` + `X-Frame-Options: DENY` prevent cross-origin framing.
- **Server-side injection**: all data access uses positional prepared statements (`node:sqlite`) — no string-built SQL. Request bodies are size-capped (100 KB). Redirect targets after actions are validated against an allowlist of application routes (no open redirect).
- **MIME sniffing**: `X-Content-Type-Options: nosniff` on every response; error pages are generic (no stack traces or store details leak).
- **Access control**: server-side checks on every route — requesters can read only their own tickets (others and unknown IDs get `Ticket unavailable`), staff cannot create tickets (`Action unavailable`), and every lifecycle action re-validates the actor/state table server side (buttons are not the enforcement point).
- **Input validation**: server-side normalization (subject: strip CR/LF, trim spaces/tabs; description/message: normalize CRLF/CR to LF) and code-point-length limits (subject 1–80, description 1–2000, message 1–1000; whitespace-only multiline values rejected), matching the browser's single-line-input behavior.

## Notes

- Account passwords are stored as scrypt hashes with per-account salts.
- Sessions survive server restarts (stored in SQLite); tests may sign in again in a fresh browser context.
- The application does not require network access, external databases, or any managed service.
