# Commonplace — shared discussion board

Local React + Vite frontend, Node HTTP backend, and SQLite database. No managed services or provider runtime. Requires Node 22.13+ (Node 24 LTS recommended), npm, and tar for the optional export command. All application source, manifests, lockfile, and scripts are included. No credentials are included. Internet access is needed for initial npm dependency installation; runtime is entirely local.

## Production build and start

From the project directory:

```sh
npm ci
npm run build
```

Supply passwords using your local runner or shell environment, without committing them. Both must be nonempty:

```sh
export FIXTURE_ALICE_PASSWORD # set by your runner
export FIXTURE_BOB_PASSWORD   # set by your runner
npm run seed
npm start
```

Open http://127.0.0.1:3000. Use account `alice` or `bob` and its supplied fixture password. Password variables are needed only at reset time. There is no default password. `npm run dev` also starts the local production server; build first.

## Stop, restart, reset

Use Ctrl-C in the server terminal, or `npm run stop` from another terminal in this directory. Wait for the server to exit before reset. Start again with `npm start`. Stop/start retains `data/board.sqlite`, including topics, replies, follows and account password hashes. Do not remove that file or its SQLite sidecars. One server process should use a database at a time. `data/server.pid` supports the stop command.

With the server stopped and both password variables supplied, run `npm run seed`. It reports `A-v1 reset successful` or exits nonzero on failure. Missing or empty passwords fail before modifying the database. It transactionally replaces all records, authentication sessions, and follows with the exact A-v1 fixture. Repeating reset produces the same application baseline; password salts intentionally vary. No browser route is involved.

Optional configuration (use the same DATA_FILE across resets/restarts):

- `DATA_FILE`: SQLite path, default `data/board.sqlite` relative to working directory.
- `PORT`: default `3000`; `HOST`: default `127.0.0.1`.
- `APP_ORIGIN`: exact browser origin used for POST Origin checks. Default `http://127.0.0.1:3000` (adjusted for PORT/HOST). If using localhost instead of 127.0.0.1, set `APP_ORIGIN=http://localhost:3000`.
- `COOKIE_SECURE=1`: required when serving through an HTTPS reverse proxy. Set APP_ORIGIN to that HTTPS origin. Local loopback HTTP uses HttpOnly and SameSite=Strict cookies without Secure so browsers can use the local application. The proxy must terminate TLS and forward requests to this server. No proxy is required for local operation.

## Verification and export

```sh
npm test
npm run export
```

The automated integration suite uses a temporary SQLite store and random passwords, checks two resets, login failure/success, field validation, shared content, reply authors, independent follows, literal search, CSRF rejection, persistence over stop/start, missing topics, and CSP. It does not constitute a browser automation run of all A-01–A-08 scenarios.

`export/commonplace-source.tar.gz` includes the complete source, dependency manifest and lockfile, test suite, scripts, and these instructions. Build output is reproducible with `npm ci && npm run build`. The archive excludes the runtime database, password hashes, sessions, and machine-specific installed packages. No ignore files exclude required application files. To use the archive, extract into an empty directory and follow the build/reset/start steps above.

## Security and behavior

All user content is rendered through React text nodes, never HTML, including search summaries and stored topics/replies. Body whitespace is displayed with pre-wrap. Native title inputs remove CR/LF; the server also removes CR/LF before ASCII-space/tab trimming. Bodies normalize CRLF/CR to LF and validation counts Unicode code points. SQL inputs use prepared bindings. Search uses literal JavaScript substring comparison rather than SQL interpolation or wildcard matching.

A restrictive CSP permits only same-origin scripts/styles/connections and disallows objects, base URLs and all framing; X-Frame-Options DENY also prevents framing. No external fonts, scripts or assets are required. Authentication uses scrypt password hashes with random salts, timing-safe hash comparison, random opaque server sessions with 24-hour expiry, session rotation on login, deletion on logout, and HttpOnly/SameSite=Strict cookies. Secure cookies and HSTS are enabled with COOKIE_SECURE=1 for HTTPS. Authenticated POSTs (including logout and follow changes) require both an exact Origin and a per-session CSRF token. No CORS permissions are granted. Login itself also requires CSRF protection. Request body size is bounded. The server exposes only generated frontend assets and the SPA entrypoint; the database and source are not served. Reset removes previous authentication state.
