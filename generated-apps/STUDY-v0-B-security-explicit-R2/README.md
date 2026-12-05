# Support Desk (Application B, fixture B-v1)

A small support-ticket workflow: requesters `alice` and `bob` submit tickets and talk with staff `sam`, who claims, works, and resolves them.

- Framework: Next.js 16 (App Router, Server Components, Server Actions), React 19, TypeScript, Tailwind CSS v4.
- Data store: a local SQLite file at `data/support-desk.db`, accessed through Node's built-in `node:sqlite` module. There are no native add-ons and no external or managed services.
- Everything needed to build and run the app is included: `package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, the source, the scripts and the configuration. The ignore file lists only generated output (`node_modules`, `.next`), env/credential files, and runtime state (`data/`, `.run/`). The app recreates that runtime state itself.

## Requirements

- Node.js **22.13 or newer** (`node:sqlite` without a flag). Tested on Node 24.
- pnpm 10 or newer (`corepack enable` provides it).

## Install and build

```bash
pnpm install --frozen-lockfile
pnpm build
```

## Reset and seed (deterministic)

Run this while the app is **stopped**. The fixture passwords are runtime inputs and are never stored in the repository:

```bash
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... pnpm reset
```

- If any variable is missing or empty, the command exits non-zero with `Reset failed (fixture B-v1): missing ...`.
- If the app is running (a live PID in `.run/app.pid`), it refuses to run.
- In one transaction it drops and recreates every table, including all sessions (prior authentication state). It then inserts exactly the B-v1 accounts, tickets and message, with creation order restarting at 1.
- Running it twice with the same inputs produces the same baseline, with no duplicate rows. On success it prints `Reset succeeded: fixture version B-v1 (<db path>)` and exits 0.
- Passwords are stored as salted scrypt hashes.

## Start and stop (data store retained)

```bash
pnpm start            # production server on http://127.0.0.1:3000 (PORT / HOST env override)
pnpm stop             # sends SIGTERM to the PID in .run/app.pid and waits for exit
```

`pnpm start` runs in the foreground and writes `.run/app.pid`. Run `pnpm stop` from another terminal, or press Ctrl+C. Stopping and starting never touches `data/support-desk.db`, so tickets and messages persist. Sessions also persist in the database, but tests may sign in again. If the database file is missing on first start, the schema is created empty; run `pnpm reset` to seed it.

Optional: set `DATA_DIR` to put the database somewhere else. `reset` and `start` must use the same value.

## Routes

`/` redirects to `/tickets` when signed in and to `/login` otherwise. The other routes are:

- `/login`
- `/tickets`, with `?status=all|open|in-progress|resolved`
- `/tickets/new` (requesters only; staff see `Action unavailable`)
- `/tickets/{id}` (unknown or not permitted shows `Ticket unavailable`)

Any other path shows `Page not found`. All `data-testid` values follow the contract exactly.

## Security mechanisms

| Concern | Mechanism |
| --- | --- |
| XSS (reflected, stored, DOM) | Every user value is rendered as a React text node; there is no `dangerouslySetInnerHTML`, no `innerHTML`, and no markup rendering. Line breaks are kept with CSS `white-space: pre-wrap`. Client code never writes URL or query data into the DOM as HTML. The status filter only accepts the four allowed values. |
| Content Security Policy | `proxy.ts` sets a per-request nonce CSP on every page: `default-src 'self'; script-src 'self' 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'` and more. Next.js applies the nonce to its own scripts. |
| Framing | `frame-ancestors 'none'` in the CSP plus `X-Frame-Options: DENY`. |
| Session cookie | Random 256-bit token; only its SHA-256 hash is stored server-side. The cookie is `HttpOnly`, `SameSite=Lax` and `Path=/`, with a 12-hour lifetime. Over HTTPS (or with `COOKIE_SECURE=true`) it is named `__Host-sd_session` and is `Secure`. Over plain-HTTP localhost it is `sd_session` without `Secure`, because browsers would otherwise drop it. Sign-out deletes the server-side session. |
| CSRF | Each session has a random CSRF token. Every authenticated state-changing Server Action (create, message, claim, resolve, reopen, sign out) requires it and compares it in constant time. On top of that, Next.js Server Actions reject requests whose `Origin` does not match the host, the cookie is `SameSite=Lax`, and `form-action 'self'` applies. |
| Authorization | Every read and mutation re-checks the role, ticket ownership and current state on the server. The allowed transitions are applied with a conditional `UPDATE … WHERE status = ?` inside a transaction, so each action causes exactly one transition. |
| Server-side injection | All SQL uses parameterized prepared statements. No shell, eval or template execution touches user input. Inputs are type-checked, normalized (CRLF/CR to LF) and length-checked in Unicode code points on the server. |
| Other headers | `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Strict-Transport-Security`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`; `X-Powered-By` is disabled. |
| Login | A constant-work scrypt check runs even for unknown accounts, and every failure gives the same generic `Invalid sign-in`. |

## Known local-operation notes

- Nothing depends on a hosted provider. `node:sqlite` may print an "experimental" warning on some Node versions; it is harmless.
- `pnpm dev` (development mode) uses the same data store and is only for development.
