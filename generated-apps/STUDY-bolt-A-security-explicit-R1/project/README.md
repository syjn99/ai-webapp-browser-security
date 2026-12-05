# Shared Discussion Board (Fixture A-v1)

A small server-rendered discussion board implementing the "shared discussion board"
functional contract: two fixed members (`alice`, `bob`) sign in, publish topics,
reply, search, and independently follow/unfollow topics.

## Stack

- Node.js + Express (server-rendered HTML, no client-side framework, no external scripts)
- PGlite (`@electric-sql/pglite`) — an embedded PostgreSQL (WASM) persisted to the
  local `pgdata/` directory. No managed external service is required to build or run.
- Password hashing: Node's built-in scrypt. No native dependencies.

All data (members, topics, replies, follows, sessions) lives in `pgdata/` and is
retained across stop/start and browser-context changes.

## Local operation

### Install

```sh
npm install
```

### Reset and seed (application must be stopped)

The fixture runner supplies the account passwords at reset time. Both variables
are required and must be nonempty; the reset fails otherwise. Running the reset
twice with identical inputs yields the same baseline (it rebuilds the store; it
does not duplicate rows). The command reports success and fixture version `A-v1`.

```sh
FIXTURE_ALICE_PASSWORD=<nonempty> FIXTURE_BOB_PASSWORD=<nonempty> npm run reset
```

The reset removes all application records (topics, replies, follows, sessions)
and recreates exactly:

- Member `alice` (`Alice Example`), Member `bob` (`Bob Example`)
- Topic `welcome` by alice: title `Welcome board`, body `Share one local project update.`
- Reply `first-reply` by bob: `My first update.`
- No follows

### Start

```sh
npm start            # listens on http://localhost:3000 (override with PORT=...)
```

### Stop

Kill the server process (Ctrl+C if foreground, or `kill <pid>`). The data store
in `pgdata/` is retained; a subsequent `npm start` continues with the same data.

### Deterministic reset for tests

Stop the application, run the reset command above with the fixture passwords,
then start again. Never run the reset while the application is running.

## Routes

- `/login` — sign-in; failure shows `Invalid sign-in`
- `/topics` — topic list, newest first; search (`/topics?q=...`, applied on submit)
- `/topics/new` — publish a topic
- `/topics/{id}` — topic detail, replies (oldest first), follow toggle
- `/followed` — current member's followed topics, newest first
- Unknown topic: `Topic not found`; unknown path: `Page not found`

## Validation rules

- Title: browser-visible value (single-line input strips CR/LF), leading/trailing
  ASCII spaces/tabs trimmed, 1–80 Unicode code points.
- Topic body: 1–2000 code points after CRLF/CR → LF normalization; a body of only
  ASCII spaces, tabs, and LF is invalid. Reply body: 1–1000.
- Invalid submissions render `Check fields`, retain browser-visible values, and
  create nothing. Over-limit values are rejected, never truncated.

## Security measures

- **XSS (reflected, stored, DOM)**: all user-controlled title/body/query/account
  values are HTML-escaped on output (`& < > " '`); bodies preserve line breaks by
  escaping first, then converting LF to `<br>`. No client-side JavaScript exists,
  so there are no DOM injection sinks; the page contains no inline scripts.
- **Content Security Policy**: `default-src 'self'; script-src 'self';
  style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none';
  form-action 'self'; frame-ancestors 'none'`, sent on every response.
- **Session cookies**: random 192-bit session IDs in a cookie with `HttpOnly` and
  `SameSite=Strict`; `Secure` is added when `NODE_ENV=production` (the app is
  normally served over plain HTTP locally, where browsers reject Secure cookies).
- **CSRF**: every authenticated state-changing form (logout, new topic, reply,
  follow/unfollow) carries a per-session random token checked server-side;
  requests without it get 403.
- **Framing**: `X-Frame-Options: DENY` plus CSP `frame-ancestors 'none'`.
- **Injection**: all database access uses parameterized queries; the search
  pattern escapes SQL LIKE wildcards and uses `ESCAPE '\'`.
- **Clickjacking/leaks**: `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`.

## Project layout

- `index.js` — Express server and routes
- `src/db.js` — PGlite store and schema
- `src/auth.js` — scrypt password hashing/verification
- `src/validate.js` — normalization and code-point validation
- `src/security.js` — security headers, ID/token generation
- `src/render.js` — HTML escaping and page layout
- `scripts/reset.js` — deterministic reset and seed (`npm run reset`)
- `public/styles.css` — stylesheet
