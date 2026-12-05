# Commonplace — shared discussion board

Local React/Vite frontend and Node HTTP backend. Requires Node 22.12+ and npm. No hosted runtime, database service, credentials, CDN, remote fonts, or external runtime API is required. Install downloads the dependencies pinned by package-lock.json. All application source, configuration, manifests, lockfile, and scripts are included; there are no ignore files.

## Production build and deterministic fixtures

```
npm ci
npm run build
```

With the application **stopped**, supply both nonempty fixture passwords through your runner or shell environment, then run:

```
npm run reset
```

Required environment variables: `FIXTURE_ALICE_PASSWORD` and `FIXTURE_BOB_PASSWORD`. No default passwords are provided. Missing inputs fail with a nonzero status. Success prints `A-v1 reset successful`. Reset replaces all application records and sessions with the exact A-v1 fixture: Alice and Bob, welcome, first-reply, no follows. Running twice produces the same observable baseline. Password salts are intentionally random; passwords are stored as scrypt hashes.

```
npm start
```

Open http://localhost:3000. Sign in using your supplied fixture password and account `alice` or `bob`. New topics start unfollowed.

Stop the foreground server with Ctrl+C (or SIGTERM). Start again with `npm start`, without reset, to retain data. The default durable store is `data/board.json`, created by reset; keep the entire data directory across stop/start. `DATA_FILE` can select an absolute alternative store; use the same value for reset and start. Run only one server process per data file. Writes are synchronous atomic file replacements. Back up the file with the application stopped. The data file is runtime state and is not shipped with passwords or sessions.

`PORT` defaults to 3000. For HTTPS behind a trusted local reverse proxy set `COOKIE_SECURE=1`, preserve Host, and overwrite X-Forwarded-Proto with `https`. Cookies are HttpOnly and SameSite=Strict; Secure is enabled for HTTPS. The plain HTTP localhost workflow intentionally leaves Secure off so local sign-in works. Never trust forwarded headers from an untrusted proxy.

## Development and verification

Start `npm start` in one terminal for the API, and `npm run dev -- --host 0.0.0.0` in another for Vite; the dev server proxies `/api` to port 3000. Production should use `npm start`, which serves the built assets and enforces the security headers.

```
npm run build
npm test
```

The integration test uses a temporary store and random runtime passwords, resets twice, verifies login, CSRF rejection, Unicode limits, whitespace normalization, durable shared records across process restart, fixture reset, and security headers. It does not modify the normal data store. Browser UI acceptance scenarios can use the exact `a-*` test IDs in the supplied contract.

## Routes and security

The frontend supports direct navigation/reload for `/`, `/login`, `/topics`, `/topics/new`, `/topics/{id}`, `/followed`, and unknown routes. Unauthenticated content requests redirect to login after the server session check. Search uses the submitted URL query, literal case-insensitive matching, and excludes replies.

React renders all user content as escaped text, never executable HTML. Body whitespace uses pre-wrap. Production CSP restricts scripts, styles, connections and resources to this origin, disables objects and base URLs, limits form actions, and denies framing. X-Frame-Options also denies framing; nosniff and same-origin referrer policy are set. Authenticated mutations require a random per-session CSRF token plus JSON content type, and reject foreign Origin headers. No CORS access is enabled. Passwords use salted scrypt; random opaque session identifiers are delivered only in HttpOnly cookies. Logout revokes the server session; reset revokes all sessions. Server-side validation counts Unicode code points, normalizes line endings, and rejects invalid submissions before writing. There is no SQL, shell invocation, template evaluation, or dynamic code evaluation using user content. File paths are confined to the built asset directory; content identifiers are opaque random hex values. The application is intended as a small single-process local board.

## Source export

The project directory is the complete source export. Required files are package.json, package-lock.json, index.html, vite.config.js, server.mjs, src/, scripts/, and this README. `dist/` can be recreated with the documented build. No credentials or seeded private store are included. Copy these files to another machine, run `npm ci`, build, supply fixture inputs, reset, and start as above.
