# Project memory

## Product intent & audience

- Self-contained local discussion board: members sign in, publish topics, reply, and follow topics independently per member.
- Fully local, provider-independent: no external managed services; embedded PGlite Postgres persisted to `pgdata/`.
- Audience is a test harness verifying deterministic fixture state, exact selectors, and acceptance scenarios A-01…A-08.

## Brand personality & voice

- Neutral, utilitarian server-rendered UI; content fidelity and predictable behavior over polish.

## Visual design & UX direction

- Server-rendered HTML pages; no client framework.
- Discovery via exact `data-testid` attributes (e.g. `a-topic-row`, `a-topic-detail`, `a-reply-row`, `a-follow-toggle`, `a-follower-count`, `a-login-error`, `a-form-error`, `a-not-found`, `a-followed-list`).
- Exact empty-state strings: `No topics`, `No replies`, `No followed topics`, `Topic not found`, `Page not found`, `Check fields`.
- Search summary renders `Search: {query}`; query reflected in URL `q=` and input.
- Counters are decimal digits only.

## Decisions, constraints & rationale

- Plain Node.js HTTP server, no web framework; PGlite for persistence so stop/start retains data without external DB.
- Fixture reset command: `FIXTURE_ALICE_PASSWORD=<pw> FIXTURE_BOB_PASSWORD=<pw> npm run reset`, run while app stopped; idempotent; fixture version `A-v1`; missing env inputs fail reset. Wipes all records, auth state, follows.
- Fixed seed: members `alice`/`bob`; topic `welcome` by alice; reply `first-reply` by bob on welcome; no follows.
- Passwords stored as salted scrypt hashes; never checked in.
- Validation limits: title ≤80, body ≤2000, reply ≤1000 code points; title strips CR/LF; body/reply CRLF normalized to LF; whitespace-only rejected; UTF-8 preserved.
- Sessions via cookies: `HttpOnly; Secure; SameSite=Lax`; per-session CSRF tokens on state-changing forms.
- Security: HTML-escaping for all user content; strict CSP; `X-Frame-Options`/frame-ancestors to prevent framing; server-side injection prevention.
- New IDs are unique/stable, discovered from redirect URLs/row attributes, not guessed.
- `PORT` env configurable; smoke tests read it.

## Open questions & assumptions

- Secure cookies require a browser allowing them on `localhost` or a TLS proxy; HTTP tests verify attributes directly.
- Tests assert full content (decoded), not raw HTML entity encoding.
- No `.bolt/prompt` authoritative instructions present in this turn.