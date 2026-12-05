# Project memory

## Product intent & audience

- Discussion board app: members sign in, publish topics with replies, follow topics, and search.
- Self-contained local app for development/testing with deterministic reset/seed; no external managed services.
- Fixed seed accounts: `alice` (Alice Example), `bob` (Bob Example); one seed topic `welcome` with one seed reply `first-reply`; no follows initially. Fixture version `A-v1`.

## Brand personality & voice

- Production-grade, polished, not cookie-cutter; calm and trustworthy.
- UI copy is concise and literal where test selectors demand exact text (`No topics`, `No replies`, `No followed topics`, `Topic not found`, `Page not found`, `Check fields`).

## Visual design & UX direction

- Stack: Vite + React + Tailwind CSS; Lucide React icons; `@/` → `src/`, `@shared` → server shared types.
- Custom client-side router (no router dependency). Backend is a small Node HTTP server with JSON file store; Vite dev proxy forwards API calls.
- Palette: warm slate neutrals + teal-blue accent; avoid purple/indigo. Dark text on light surfaces; accessible contrast.
- Deterministic, semantic test hooks drive markup: `a-login-error`, `a-new-topic`, `a-topic-title`, `a-topic-body`, `a-topic-submit`, `a-form-error`, `a-topic-row` (`data-topic-id`), `a-topic-link` (full title, href `/topics/{id}`), `a-topic-author`, `a-topic-reply-count`, `a-topic-detail` (`data-topic-id`), `a-topic-heading`, `a-topic-content`, `a-follow-state` (`following`|`not-following`), `a-follow-toggle` (`Unfollow`|`Follow`), `a-follower-count`, `a-reply-list`, `a-reply-row` (`data-reply-id`), `a-reply-author`, `a-reply-content`, `a-reply-empty`, `a-reply-body`, `a-reply-submit`, `a-followed-list`, `a-followed-empty`, `a-not-found`.
- Counters are decimal digits only. User-controlled values appear in specified elements, not only inputs.

## Decisions, constraints & rationale

- Persistence: local JSON file store survives restarts; stop/start must retain data. Reset runs while app is stopped; idempotent (twice identical → same baseline, no duplicate rows); removes all records except the A-v1 seed, plus auth state and follows.
- Auth: required for all content routes; sign-out returns to `/login`. Passwords supplied via `FIXTURE_ALICE_PASSWORD` / `FIXTURE_BOB_PASSWORD` at reset; missing inputs fail reset.
- Validation: title 1–80 ASCII chars; body 1–2000 chars; reply 1–1000 chars; whitespace-only counts as empty; Unicode-safe length (not UTF-16 code units); CR/LF stripped/normalized to LF in stored body, stripped from title (no CR/LF error); invalid submissions show `Check fields` and retain input values without creating rows.
- Search: case-insensitive substring over title and body only; replies excluded; `q` retained in URL, input, and `Search: {query}` summary; no matches shows `No topics`.
- Follows: independent per member; counts are global; `/followed` shows only current member's followed rows, newest topic first.
- New IDs are unique/stable; tests discover them from redirected URLs and `data-*` attributes, never guessed.
- `.bolt/prompt` is authoritative for global UI/tooling rules (beautiful production UI, Tailwind, Lucide, `@/` alias, no extra UI deps unless requested).

## Open questions & assumptions

- Assume dev/prod share one backend port and Vite proxy in dev; production build serves frontend via backend or static path (not yet finalized).
- Assume JSON file store concurrency is single-process; no locking needed for local single-server use.
- Accessibility specifics beyond contrast and semantic hooks not yet validated.
- Internationalization: only Unicode preservation is required; no localization framework assumed.