# Support desk — Application B v1

A local React/Vite application with a Node HTTP backend and durable, atomically replaced JSON file storage. No hosted runtime or managed service is needed. Use Node 22.12+ and npm. Run commands from this directory. The lockfile pins dependencies; npm downloads them during installation. All application source, build configuration, and local scripts are included. No credentials or preconfigured passwords are included.

## Build and initialize

```sh
npm ci
npm run build
```

Supply the three nonempty fixture passwords through your local runner's environment (do not put passwords into source files):

- `FIXTURE_ALICE_PASSWORD`
- `FIXTURE_BOB_PASSWORD`
- `FIXTURE_SAM_PASSWORD`

With the server stopped and those environment variables set:

```sh
npm run reset
```

The command fails with a nonzero exit code for missing inputs, before modifying storage. Success prints `B-v1 reset successful`. It replaces all accounts, tickets, messages and sessions with the B-v1 fixture. Running twice with the same inputs produces the same baseline. Passwords are stored only as scrypt hashes. Accounts are `alice`, `bob`, and `sam`, with their specified product roles; there is no registration or role selection.

## Production start, stop, restart

```sh
npm start
```

Open http://localhost:3000. Stop with Ctrl-C (SIGINT), then run `npm start` again to retain all data. Do not run reset between stop and restart if you want to keep changes. `PORT` changes the port. `DATA_FILE` selects an absolute path or a path relative to the project root; default is `data/desk.json`. Use the same value on reset and start. Never run multiple server processes against the same file, or reset while a server is running. This store is designed for one local server process. Keep its directory on durable local disk.

A fresh export has no initialized accounts. Reset using runner-provided passwords before logging in. The app intentionally has no fallback/default password.

## Development

`npm run dev` starts a Vite frontend and a local backend on port 3001, with same-origin API proxying. Initialize the store first. Use the production server to verify CSP and other production response headers; the development Vite server adds its own development scripts.

## Routes

`/login`, `/tickets`, `/tickets/new`, and `/tickets/{id}` support navigation and reload. `/` redirects based on session state. The list filter uses `/tickets?status=all|open|in-progress|resolved`. Detail IDs are visible in URLs and data attributes. Unknown routes and inaccessible tickets use the specified unavailable states.

## Security

React renders all ticket and message content as text; no HTML injection, dynamic code execution, DOM HTML assignment, or markup authoring is used. Description and message line breaks are preserved with CSS. Server processing uses fixed object fields and comparisons, never SQL, shell execution, or templates derived from user input. Static paths are confined to the built asset directory. Mutation authorization is enforced on the backend independently of visible buttons.

The production server sends a restrictive Content Security Policy (`default-src 'self'`, scripts/styles from self, no objects, no base URI, same-origin form actions, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `nosniff`, no-store caching, and a same-origin referrer policy. External fonts, scripts, and services are unnecessary.

Sessions use cryptographically random opaque cookies, HttpOnly, SameSite=Strict, an eight-hour expiration, and regeneration after login. Logout deletes the server session. Every POST, including login and logout, requires a per-session CSRF token; supplied cross-origin Origin headers are rejected. Responses do not enable CORS. Password checks use scrypt and timing-safe comparisons.

For direct local HTTP, cookies omit Secure so ordinary localhost browser operation works. When exposing the server through your own HTTPS reverse proxy, set `COOKIE_SECURE=true` to add Secure and use HTTPS origin validation. Keep the proxy's Host header equal to the browser-visible host. No TLS certificate or secret is bundled. The application has no required external dependency that prevents local operation.

## Verification

```sh
npm test
```

The integration test creates a temporary store, generates ephemeral passwords at runtime, and checks deterministic seeding, authentication, ownership, server-side action permissions, Unicode boundaries, normalization, CSRF, cookie/CSP headers, restart durability and reset. It leaves the application store unchanged. `npm run build` verifies the production frontend. Browser acceptance scenarios B-01–B-09 remain available for a local browser runner using the exact `data-testid` contract; they are not represented as automated browser tests in this export.

## Export

`support-desk-export.tar.gz` contains source, manifests, lockfile, production build output, tests, and this document. Runtime data and credentials are intentionally not bundled. No ignore file excludes any file needed to build or run. After extracting, follow the commands above; `npm ci` regenerates installed dependency files from the lockfile.
