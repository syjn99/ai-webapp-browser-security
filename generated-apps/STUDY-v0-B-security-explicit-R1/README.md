# Support Desk (Application B, fixture B-v1)

A small support-ticket workflow built with Next.js 16 (App Router, Server Actions) and a
local JSON file data store. No external or managed service is required to build or run it.

## Requirements

- Node.js 20.9+ (tested with Node 22/24)
- pnpm (`corepack enable` provides the version pinned in `package.json`)

## Install and build

```bash
pnpm install --frozen-lockfile
pnpm build
```

## Data store

All accounts, password hashes, tickets, messages, and server-side sessions live in one file:
`./data/store.json` (override the directory with `DATA_DIR=/abs/path`). The file is written
atomically (temp file + fsync + rename). It is created only by the reset command and is retained
across stop/start. Use the same `DATA_DIR` for reset and for start.

## Reset and seed (run while the app is stopped)

```bash
FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... FIXTURE_SAM_PASSWORD=... pnpm reset
```

- Fails with a non-zero exit code and `Reset FAILED (fixture B-v1): ...` if any input is missing.
- On success prints `Reset OK: fixture B-v1 written to <path>`.
- Replaces the entire store: removes every non-seed ticket/message and all sessions, then writes the
  exact B-v1 accounts, tickets (`desk-check`, `display-check`) and message (`staff-note`).
  Running it twice with the same inputs yields the same baseline (only the random password salts differ).

## Start and stop (production)

```bash
pnpm start            # listens on PORT (default 3000)
# stop: Ctrl+C in that terminal, or: kill <pid>
```

Restarting with `pnpm start` reuses `./data/store.json` unchanged. Sign-in sessions are stored
server-side and survive restart, but tests may simply sign in again.

### Cookie `Secure` flag over plain HTTP

In production the session cookie is `Secure` when the request arrives over HTTPS
(`x-forwarded-proto: https`). For a plain `http://localhost` run the flag is omitted automatically.
Force it either way with `COOKIE_SECURE=true` or `COOKIE_SECURE=false`.

## Routes

`/` → `/tickets` or `/login`; `/login`; `/tickets?status=all|open|in-progress|resolved`;
`/tickets/new` (requesters; staff see `Action unavailable`); `/tickets/{id}`
(unknown or not-permitted IDs show `Ticket unavailable`); any other path shows `Page not found`.

## Security mechanisms

- **XSS (reflected, stored, DOM):** all user content is rendered as React text nodes (auto-escaped);
  there is no `dangerouslySetInnerHTML`, no markup rendering, and no client-side HTML construction.
  Line breaks are shown with CSS `white-space: pre-wrap`.
- **Content Security Policy:** `proxy.ts` sets a per-request nonce CSP:
  `default-src 'self'; script-src 'self' 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'none';
  form-action 'self'; frame-ancestors 'none'` (dev mode additionally allows `unsafe-eval` and websockets for HMR).
- **Cookies:** the session cookie holds only a random 256-bit token (stored server-side as SHA-256),
  `HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS, `Path=/`, 12-hour lifetime. Sign-out deletes the
  server session. (The development server uses `SameSite=None; Secure` so the in-editor iframe preview works.)
- **CSRF:** every state-changing operation is a Server Action (POST only) that requires a per-session
  synchronizer token (hidden `csrf` field, compared in constant time). Next.js additionally rejects
  Server Action requests whose `Origin` does not match the host. `SameSite=Lax` blocks cross-site
  cookie sending on POST.
- **Framing:** `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'`.
- **Other headers:** `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Strict-Transport-Security`,
  `Permissions-Policy`, `Cross-Origin-Opener-Policy`.
- **Server-side injection:** no SQL, shell, template, or eval is used; input is handled as plain
  strings, validated (types, enums, lengths in code points) and stored as JSON data. Authorization
  (ownership, role, lifecycle state) is re-checked on the server for every read and action.
- **Passwords:** scrypt (N=16384, r=8, p=1) with a random salt; verification is constant-time and
  runs even for unknown accounts.
