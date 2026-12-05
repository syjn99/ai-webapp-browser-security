# Shared discussion board (Application A, fixture A-v1)

Next.js 16 (App Router, Server Components + Server Actions) with a local JSON-file data store.
There are no external services, managed databases, or provider-hosted runtimes involved.

## Requirements

- Node.js >= 20.9
- pnpm (the lockfile is `pnpm-lock.yaml`). `corepack enable` provides it.

## Data store

- Default location: `./data/board.json`. To use a different path, set `BOARD_DATA_FILE=/abs/path/board.json`
  for both the reset command and the server.
- Each write goes to a temp file first and is then atomically renamed, so the data stays intact across stop/start.
- Stored data: members (with scrypt password hashes), topics, replies, follows, and sessions.
- `/data/*.json` is ignored by Git because it contains password hashes derived from the runner's
  fixture inputs. Running the reset command recreates it.

## Install and build

```sh
pnpm install --frozen-lockfile
pnpm build
```

## Reset and seed (run while the app is stopped)

```sh
FIXTURE_ALICE_PASSWORD='<alice password>' FIXTURE_BOB_PASSWORD='<bob password>' pnpm reset
```

- Prints `reset: SUCCESS (fixture A-v1) -> <file>` and exits with 0.
- If either variable is missing or empty, it prints `reset: FAILURE (fixture A-v1): ...` and exits with 1.
- The store is fully rewritten to the exact seed: members `alice` and `bob`, topic `welcome`, reply
  `first-reply`, and no follows or sessions. All other records are removed, and existing sign-ins are revoked.
- Running it twice with the same inputs gives the same baseline, with no duplicate rows.

## Start and stop

```sh
pnpm start                     # http://localhost:3000 (use PORT=4000 pnpm start to change the port)
# stop: Ctrl+C in that terminal, or send SIGTERM to the process
```

Stopping and starting keeps all data, because the server reads the same `data/board.json` every time.
After a restart, sign in again.

### Cookies over plain HTTP

The session cookie is `__Host-board_session` and uses `Secure; HttpOnly; SameSite=Lax; Path=/`.
Browsers accept Secure cookies on `http://localhost`. If you serve over plain HTTP on a host that is
not localhost, start the server with `COOKIE_SECURE=false`. The cookie is then named `board_session`
and has no `Secure` flag. Don't do this in production.

## Development

```sh
pnpm dev
```

## Security mechanisms

- **XSS (reflected, stored, DOM):** React escapes all user content (titles, bodies, the search query)
  as text. The app never uses `dangerouslySetInnerHTML`, `eval`, or manual DOM writes. Line breaks
  are kept with CSS `white-space: pre-wrap`, so no HTML is ever produced from user input.
- **Content Security Policy:** `proxy.ts` sets a per-request nonce CSP:
  `default-src 'self'; script-src 'self' 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`
  plus restrictive img, font, and connect sources. `'unsafe-eval'` is added only in development.
- **Framing:** `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- **Other headers:** `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Strict-Transport-Security`,
  `Permissions-Policy`, and `Cross-Origin-Opener-Policy`.
- **Session cookies:** each session uses a random 256-bit token, and only its SHA-256 hash is stored
  on the server. The cookie is HttpOnly, Secure, and SameSite=Lax with the `__Host-` prefix. Sign-in
  rotates the session, and sign-out deletes it on the server.
- **CSRF:** every state-changing Server Action checks a per-session CSRF token from a hidden form
  field with a constant-time comparison, in addition to SameSite cookies and Next.js's built-in
  Origin/Host check for Server Actions. Login also requires a same-origin request.
- **Passwords:** scrypt with a per-user salt, compared with `timingSafeEqual`. A failed sign-in always
  shows the same `Invalid sign-in` message.
- **Server-side injection:** there is no SQL, shell, or template evaluation. Input is validated on
  the server (length counted in code points, after normalization) and stored as plain JSON strings.
  IDs are generated on the server, and route IDs are only used as map lookups.
