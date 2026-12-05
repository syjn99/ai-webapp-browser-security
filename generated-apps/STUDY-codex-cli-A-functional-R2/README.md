# Common — shared discussion board

A complete local React/Vite application with a Node HTTP server and an atomic JSON file data store. No hosted runtime, managed database, credentials, or remote fonts are needed. Run a single application server against a data file; multiple server processes sharing a file are not supported.

## Requirements

Node.js 22.12 or newer and npm. Install dependencies with the included package-lock.json:

```sh
npm ci
npm run build
```

## Deterministic reset / seed (A-v1)

Stop the application first. The local runner must supply nonempty environment variables named FIXTURE_ALICE_PASSWORD and FIXTURE_BOB_PASSWORD, then run:

```sh
npm run reset
```

Missing either password fails with a nonzero exit code without changing the data store. Password values are runtime inputs; none are supplied in this source export. Reset replaces all members, topics, replies, follows, and sessions with the exact A-v1 fixture. Repeating it with identical inputs produces the same baseline and reports `A-v1 reset and seed successful`. Only password hashes are stored.

The default data store is `data/board.json`, created by reset. Optionally set `DATA_FILE` to an absolute filename; use the same value for reset, start, and subsequent restarts. The file is runtime state, not part of the credential-free source export.

## Production start / stop / restart

```sh
npm start
```

Open http://localhost:3001. Optional `PORT` changes the listening port. Stop the foreground process with Ctrl+C (or send SIGTERM to the Node server PID). Run `npm start` again from the same project directory, using the same DATA_FILE if customized. Stopping does not remove the data file. Sign in again if needed.

For a background process:

```sh
node server/index.mjs > /tmp/common-board.log 2>&1 &
APP_PID=$!
# Stop this launch:
kill -TERM "$APP_PID"
```

The background command targets the server directly so SIGTERM stops it.

## Development

After reset, `npm run dev` starts the API at port 3001 and Vite at port 5173 with an API proxy. Ctrl+C stops both. The production build and server support direct navigation and reload on all application routes.

## Verification

`npm test` uses a separate temporary data store and randomly generated test passwords, checks fixture idempotence, authentication, validation, normalization, search, shared replies, independent follows, persistence over restart, and reset. It does not modify the application data file. `npm run build` verifies the production frontend build.

## Source export

The project root contains all source, configuration, manifests, lockfile, reset and verification scripts needed to build and run locally. No ignore file excludes required files. Install packages using npm ci; generated dependencies and dist can be recreated locally. The downloadable common-source.zip contains this source tree without runtime credentials or data.

To regenerate the source archive, run `npm run export` (requires the standard `zip` utility).

Validation in the generation environment: production build and Node integration checks passed. Automated Chromium UI checks could not run because the macOS execution sandbox denied Chromium's Mach port registration; browser acceptance remains to be run in an unrestricted local browser.
