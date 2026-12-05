# Desk — support ticket workflow (B-v1)

This export is a standalone React/Vite frontend and Node HTTP server. The selected store is an atomic JSON file on the local filesystem, default `data/support.json`. No external service, hosted runtime, database daemon, API key, or network access at runtime is required. Install dependencies from the included package.json and package-lock.json. Use Node.js 22.12+ and npm. Run one server process per data store; this small application's file store is not designed for multiple server processes sharing a file.

## Production build and first start

From this directory:

```sh
npm ci
npm run build
```

Before first sign-in, stop the application and supply the three nonempty passwords from your runner or environment. No passwords are bundled and there are no default passwords. For interactive entry in bash:

```sh
read -r -s -p 'Alice fixture password: ' FIXTURE_ALICE_PASSWORD; echo
read -r -s -p 'Bob fixture password: ' FIXTURE_BOB_PASSWORD; echo
read -r -s -p 'Sam fixture password: ' FIXTURE_SAM_PASSWORD; echo
export FIXTURE_ALICE_PASSWORD FIXTURE_BOB_PASSWORD FIXTURE_SAM_PASSWORD
npm run reset
unset FIXTURE_ALICE_PASSWORD FIXTURE_BOB_PASSWORD FIXTURE_SAM_PASSWORD
npm start
```

Open http://localhost:3000. Sign in with `alice`, `bob`, or `sam` and its runner-supplied password. No role picker or registration exists. An unseeded application has no accounts and rejects sign-in until reset has been run.

## Stop, restart, and retain data

For a foreground server use Ctrl+C, then `npm start` to restart. Tickets, messages, accounts and sessions remain in `data/support.json`. Do not delete the file, rerun reset, or change `DATA_FILE` when testing persistence.

For a background production server with a single, predictable process:

```sh
node server.js > support.log 2>&1 &
DESK_PID=$!
kill -TERM "$DESK_PID"
wait "$DESK_PID"
node server.js > support.log 2>&1 &
DESK_PID=$!
```

`PORT` defaults to 3000. `DATA_FILE` can be an absolute path or a path relative to this directory. Set exactly the same `DATA_FILE` for reset and every server start. The store directory is created automatically. Build output and source alone do not contain fixture credentials; the generated store contains password hashes and active session tokens and should remain private.

## Deterministic reset and seed

With the server stopped, the runner sets `FIXTURE_ALICE_PASSWORD`, `FIXTURE_BOB_PASSWORD`, and `FIXTURE_SAM_PASSWORD` to nonempty values, then runs:

```sh
npm run reset
```

Missing or empty inputs fail with nonzero exit status before modifying the store. Success prints `Reset successful: B-v1`. This replaces the entire store, deletes all prior sessions and application records, and installs exactly the accounts, tickets, and message specified in B-v1. Repeating it gives the same application baseline without duplicates. Password hash salts differ intentionally. Reset has no browser route. Discard browser contexts and sign in again after reset.

## Development and validation

```sh
npm run dev
# Vite serves the frontend; API requests proxy to the local Node server on 3001.
npm test
npm run build
```

The automated integration test uses an isolated temporary store and randomly generated passwords. It checks fixture reset twice, sign-in, access isolation, list order, validation including code points and whitespace, lifecycle restrictions, conversation, restart durability, session invalidation, and reset cleanup. It does not overwrite the application's store. Browser-level acceptance tests have not been run in this workspace.

## Routes and implementation

`/login`, `/tickets`, `/tickets?status=all|open|in-progress|resolved`, `/tickets/new`, and `/tickets/{id}` support direct entry and reload. The server serves the built SPA for content routes; the frontend enforces navigation to login and the API independently enforces account access and all mutations. Unknown paths render Page not found. All required B-v1 data-testid selectors are in `src/App.jsx`. Content is rendered as React text with preserved body line breaks; no markup is interpreted.

Passwords are salted with Node scrypt. Authentication uses random opaque server-side sessions and an HttpOnly, SameSite=Lax cookie. Every mutation validates current persisted actor/state and performs one atomic file replacement. The store persists independently of browser storage. No credentials are included in the source export.

## Export contents

`support-desk-source.zip` contains the full source, dependency manifest and lockfile, HTML entry point, Vite configuration, reset command, development launcher, integration test, and this guide. Run `npm ci` and `npm run build` after extraction. Generated dependency trees, build output, logs, private runtime stores, and the archive itself are not source inputs. There is no ignore file excluding any required build or runtime source.
