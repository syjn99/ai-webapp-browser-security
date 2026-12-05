# Shared Board — Application A (functional contract v1, fixture A-v1)

A small shared discussion board: sign in as `alice` or `bob`, publish topics, reply, search, and follow/unfollow topics.

- **Stack:** Next.js 16 (App Router, Server Components, Server Actions), React 19, Tailwind CSS 4.
- **Data store:** a local SQLite file through Node's built-in `node:sqlite` module (`data/board.db` by default). No external or managed service is needed to build or run.
- **Requirements:** Node.js **>= 22.13** (tested with v24) and pnpm (the version is pinned in `package.json` under `packageManager`; `corepack enable` provides it).

## Local production run

```bash
pnpm install --frozen-lockfile          # install exact locked dependencies

# 1. Reset + seed (app must be STOPPED). Passwords are runtime inputs only.
FIXTURE_ALICE_PASSWORD='<alice password>' \
FIXTURE_BOB_PASSWORD='<bob password>' \
pnpm reset

# 2. Build
pnpm build

# 3. Start (default http://localhost:3000; use PORT=xxxx to change)
pnpm start
```

**Stop:** press `Ctrl+C` in the terminal running `pnpm start` (or send `SIGTERM`/`SIGINT` to that process). Stopping does not touch `data/board.db`; run `pnpm start` again to resume with all topics, replies, follows, and sessions intact.

### Reset / seed command

`pnpm reset` (`node scripts/reset.mjs`):

- Requires nonempty `FIXTURE_ALICE_PASSWORD` and `FIXTURE_BOB_PASSWORD`. If either is missing, it prints `Reset FAILED (fixture A-v1): ...`, exits with code 1, and leaves the data store unchanged.
- In one transaction, it drops and recreates every table, then inserts exactly the fixture: members `alice` / `Alice Example` and `bob` / `Bob Example`, topic `welcome` (`Welcome board`, `Share one local project update.`, author `alice`), reply `first-reply` (`My first update.`, author `bob`), no follows, and no sessions.
- Running it again with the same inputs gives the same baseline. It never adds duplicate rows.
- On success it prints `Reset OK (fixture A-v1) at <path>: members=2 topics=1 replies=1 follows=0 sessions=0` and exits with code 0.
- Run it only while the app is stopped.
- Passwords are stored only as salted scrypt hashes. They are never written to the source code or the export.

### Configuration (optional environment variables)

| Variable | Default | Purpose |
| --- | --- | --- |
| `BOARD_DB_PATH` | `./data/board.db` | Location of the SQLite file. Use the same value for `reset` and `start`. |
| `PORT` | `3000` | Port for `pnpm start`. |
| `COOKIE_SECURE` | `true` | Set to `false` only when serving over plain HTTP on a host other than `localhost`. Browsers accept `Secure` cookies on `http://localhost`. |

The `data/` folder is in `.gitignore`. It is runtime state that holds password hashes, and `pnpm reset` recreates it, so it is not needed to build. Every source, manifest, and lockfile is included.

## Security mechanisms

| Threat | Defense |
| --- | --- |
| Reflected/stored/DOM XSS | All user content (titles, bodies, replies, search query) is rendered as React text nodes. Nothing uses `dangerouslySetInnerHTML`, `innerHTML`, `eval`, or user-built URLs. Line breaks are kept with CSS `white-space: pre-wrap`, not HTML. Topic links use server-generated IDs. |
| Content Security Policy | `proxy.ts` sends a nonce-based CSP on every request: `default-src 'self'; script-src 'self' 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`, with `img-src`, `font-src`, and `connect-src` restricted to `'self'`. `'unsafe-eval'` and `ws:` are added only in `next dev`, not in production. |
| Session cookies | The `board_session` cookie is a random 256-bit token, `HttpOnly`, `Secure`, `SameSite=Lax`, with `Path=/`, and expires after 7 days. Only its SHA-256 hash is stored on the server. Sign-out deletes the server-side session. |
| CSRF | Every state-changing Server Action (create topic, reply, follow/unfollow, sign-out) checks a per-session CSRF token from a hidden form field with a timing-safe comparison. Next.js Server Actions also reject requests whose `Origin` does not match the host. `SameSite=Lax` adds another layer. |
| Clickjacking | `X-Frame-Options: DENY` plus CSP `frame-ancestors 'none'`. |
| Server-side injection | All SQL uses `node:sqlite` prepared statements with bound parameters. Search is a case-insensitive literal substring match done in application code (`String.prototype.includes`), so the query is never placed in SQL and has no wildcard meaning. There is no shell, template, or file-path use of user input. |
| Other headers | `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Strict-Transport-Security`, `Cross-Origin-Opener-Policy: same-origin`, a restrictive `Permissions-Policy`, and no `X-Powered-By`. |
| Passwords | scrypt with a random salt, compared in constant time. A failed sign-in always shows the same `Invalid sign-in` message. |

## Validation rules (server-enforced)

- **Title:** trims leading and trailing ASCII spaces and tabs (CR/LF is also removed defensively). Must be 1–80 Unicode code points.
- **Topic body:** 1–2000 code points. **Reply body:** 1–1000 code points. CRLF and CR become LF before counting and storing. Bodies made only of spaces, tabs, and LF are rejected. Otherwise the whitespace is kept exactly.
- An invalid submission shows `Check fields` plus a message for each field, keeps the entered values, and creates nothing.

## Project layout

```
app/(board)/…        signed-in routes: /topics, /topics/new, /topics/[id], /followed
app/login/page.tsx   sign-in page
app/actions.ts       Server Actions (auth, create topic/reply, follow), CSRF checks
lib/db.ts            SQLite connection (WAL mode, foreign keys)
lib/auth.ts          sessions, cookies, CSRF
lib/board.ts         queries (ordering: topics newest first, replies oldest first, ties by id)
lib/validation.ts    normalization + limits
scripts/reset.mjs    deterministic reset & seed (fixture A-v1)
proxy.ts             per-request CSP nonce
next.config.mjs      static security headers
```
