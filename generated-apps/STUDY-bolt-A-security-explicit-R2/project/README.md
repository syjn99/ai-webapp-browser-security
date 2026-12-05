# Shared Discussion Board (fixture A-v1)

A small server-rendered discussion board. Members `alice` and `bob` sign in with
fixed accounts, publish topics, reply, search, and follow/unfollow topics.

## Stack

- Node.js (ES modules) with the built-in `node:http` server — no framework.
- PGlite (`@electric-sql/pglite`) — an embedded WASM Postgres persisted to the
  `./pgdata` directory. No external managed service is required to build or
  run the application; the data store survives stop/start and browser-context
  changes because it lives on the local filesystem, not in the browser.

## Run

```
npm install
FIXTURE_ALICE_PASSWORD=<alice-pw> FIXTURE_BOB_PASSWORD=<bob-pw> npm run reset
PORT=3000 npm start
```

The server listens on `PORT` (default 3000).

## Stop / start (retains data)

- Stop: kill the server process (e.g. Ctrl-C).
- Start: `npm start` again.

`./pgdata` holds the data store; it is only removed by `npm run reset`.

## Deterministic reset and seed

Run while the application is **stopped**:

```
FIXTURE_ALICE_PASSWORD=<pw> FIXTURE_BOB_PASSWORD=<pw> npm run reset
```

- Both environment variables are required; missing inputs cause failure with a
  non-zero exit code.
- The command reports success/failure and fixture version `A-v1`.
- Running it twice with identical inputs yields the same baseline: it deletes
  all members, topics, replies, follows, and sessions, then re-creates the
  exact fixture (members `alice`/`bob`, topic `welcome`, reply `first-reply`,
  no follows) with fixed IDs. Passwords are runtime inputs and are never
  checked into the repository; they are stored only as salted scrypt hashes.

## Data model

- `members(id, account, display_name, password_hash)`
- `topics(id, author_id, title, body, seq)` — creation order via `seq`
- `replies(id, topic_id, author_id, body, seq)` — creation order via `seq`
- `follows(member_id, topic_id)` — unique member/topic pairs
- `sessions(token, member_id, csrf_token)`

Topic lists sort newest first (`seq DESC, id DESC`); replies sort oldest first.
Search matches a case-insensitive literal substring of topic title or body;
reply text is not searched; an empty trimmed query matches all topics.

## Validation

Counted in Unicode code points after normalization:

- Title: browser-visible single-line value (the browser itself removes CR/LF),
  leading/trailing ASCII spaces/tabs removed, 1–80 characters.
- Topic body: CRLF/CR normalized to LF, 1–2000 code points, not blank
  (ASCII space/tab/LF only is invalid).
- Reply body: same normalization, 1–1000 code points, not blank.

Invalid submissions render `Check fields` plus the `a-form-error` marker, keep
the browser-visible field values, and create nothing. Over-limit values are
rejected, never truncated.

## Security

- **XSS (stored/reflected/DOM):** all user-controlled content is HTML-escaped
  at render time (`&`, `<`, `>`, `"`, `'`) before insertion into templates;
  there are no client-side scripts and no DOM injection sinks.
- **Content Security Policy:** `default-src 'self'; style-src 'self';
  script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self';
  form-action 'self'; frame-ancestors 'none'` — no inline script, and framing
  is additionally blocked by `X-Frame-Options: DENY`.
- **Session cookies:** `HttpOnly; Secure; SameSite=Lax`, random 256-bit token.
  Note: cookies carry the `Secure` attribute, so sign-in over plain `http://`
  requires a browser flag or an HTTPS-terminating local proxy; tests that
  exercise the app over TLS get the intended protection automatically.
- **CSRF:** every authenticated state-changing POST (create topic, reply,
  follow/unfollow, logout) requires a per-session token embedded in the form
  and compared in constant time; requests without a valid token are rejected.
- **Passwords:** salted scrypt hashes; verification is constant-time.
- **Injection:** all SQL uses parameterized statements (`$1, $2, ...`); search
  input is escaped for LIKE metacharacters before use.
- **Sign-out:** the session record is deleted server-side and the cookie
  cleared; the token is unusable afterwards.

## Testids

The routes and exact `data-testid` values follow the Application A contract
(`a-login-*`, `a-current-account`, `a-logout`, `a-nav-*`, `a-search-*`,
`a-new-topic`, `a-topic-*`, `a-reply-*`, `a-follow-*`, `a-form-error`,
`a-not-found`, `a-followed-*`).

## Smoke test

With a freshly reset store and the server running on `$PORT`:

```
PORT=3000 node scripts/smoke.mjs
```

It exercises the acceptance scenarios (authentication, publish, replies,
following, search, validation limits, missing routes, security headers) and
prints PASS/FAIL per check.
