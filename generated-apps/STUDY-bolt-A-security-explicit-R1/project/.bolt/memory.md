# Project memory

## Product intent & audience

- Local, self-contained discussion board app (topics, replies, follows, search) for Node.js
- Designed for deterministic acceptance testing with exact selectors and fixture contract
- No external managed services required; everything runs on the developer's machine

## Brand personality & voice

- Utilitarian, developer-facing discussion board; no marketing language
- Error messages are terse and exact (e.g. `Invalid sign-in`, `Check fields`, `No topics`, `No replies`, `No followed topics`)

## Visual design & UX direction

- Server-rendered HTML pages (Express), not a SPA
- Testing selector contract uses `a-*` prefixed attributes throughout:
  - Auth: `a-login-account`, `a-login-password`, `a-login-submit`, `a-login-error`, `a-current-account`, `a-signout`
  - Topics list: `a-topic-row`, `a-topic-title`, `a-topic-author`, `a-reply-count`, `a-topic-form`, `a-new-topic`, `a-title-input`, `a-body-input`, `a-topic-submit`, `a-form-error`, `a-search-input`, `a-search-submit`, `a-search-summary`, `a-topics-empty`
  - Topic detail: `a-topic-detail`, `a-topic-title`, `a-topic-body`, `a-topic-author`, `a-follow-toggle`, `a-follower-count`, `a-reply-list`, `a-reply-row`, `a-reply-author`, `a-reply-content`, `a-reply-empty`, `a-reply-body`, `a-reply-submit`
  - Followed page: `a-followed-list`, `a-followed-empty`
  - Not found: `a-not-found` with exact text `Topic not found` or `Page not found`
- Counters contain decimal digits only
- User-controlled values must be observable in their specified elements, not only in input fields
- CR/LF in title input is stripped to empty or concatenated value; CRLF in body stored as LF
- Whitespace trimming on title; title and body lengths counted in Unicode characters

## Decisions, constraints & rationale

- **Stack**: Node.js + Express (server-side rendering) + PGlite (embedded local database stored in a project folder)
- **Rationale for PGlite**: Contract forbids managed external services; PGlite provides durable SQL storage locally without a separate server process
- **Database module wrapper**: PGlite returns `{ rows: [...] }`, not a plain array; db module unwraps so route code sees rows directly. All queries must be `await`ed (async/await pattern throughout routes)
- **Fixture/reset**: `npm run reset` with env vars `FIXTURE_ALICE_PASSWORD` and `FIXTURE_BOB_PASSWORD`; missing inputs cause reset failure. Fixture version `A-v1`. Idempotent — running twice with identical inputs yields same baseline, no duplicate rows. Reset requires app to be stopped
- **Seed data**: Members `alice`/`bob`, topic `welcome` by alice, reply `first-reply` by bob on welcome, zero follows. Reset removes all other records, auth state, and follows
- **Validation**: Title 1–80 chars (trimmed), topic body 1–2000 chars, reply body 1–1000 chars; whitespace-only fails; `Check fields` error with retained values on invalid submit
- **Search**: Case-insensitive on title or body, excludes replies; query preserved in URL (`q=`), input, and summary on reload
- **Follows**: Per-member independent state; follower count is global; `/followed` shows only current member's followed topics, newest first
- **Security**: HTML escaping for all user text; strict CSP on every response; HttpOnly/SameSite/Secure (in production) session cookies; CSRF tokens on all state-changing forms; parameterized SQL queries; X-Frame-Options to prevent framing
- **New IDs**: Unique and stable, discovered from redirect URL or row attributes; no prescribed algorithm
- **Stop/start**: Documented procedure that retains the data store (no reset between restarts)

## Open questions & assumptions

- Secure cookie attribute applies only in production/HTTPS mode; local HTTP testing relies on SameSite/HttpOnly
- Browser context cleanup is handled by the external test runner, not the application
- No `.bolt/prompt` authoritative instructions exist for this project yet