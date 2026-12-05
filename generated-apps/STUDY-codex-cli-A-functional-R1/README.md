# Commonplace — shared discussion board

React 19 + Vite frontend, Node HTTP server, local SQLite database. Requires Node 22.13+ (with built-in `node:sqlite`) and npm. No hosted runtime, external service, credentials, CDN, or external font is required. All application source, manifests, lockfile, configuration, and tests are included. Run commands from this directory.

## Install and production build

```sh
npm ci
npm run build
```

## Deterministic reset and seed

Stop the server first. Supply both nonempty passwords as runtime environment inputs. For example, the local runner exports `FIXTURE_ALICE_PASSWORD` and `FIXTURE_BOB_PASSWORD` before invoking:

```sh
npm run reset
```

Missing/empty inputs fail with a nonzero exit code. Successful reset reports `A-v1 reset successful`. It deletes every topic, reply, follow, member and session and recreates the exact A-v1 fixture. Repeating it produces the same baseline. Passwords are stored as scrypt hashes; no fixture password is supplied in this export. Sign in as `alice` or `bob` using the respective runner-supplied password. There is no registration or default password.

## Start and stop

```sh
npm start
```

Open http://localhost:3001. Stop with Ctrl+C (SIGINT), or send SIGTERM to the Node process. Start again with `npm start`; do not reset. SQLite at `data/board.sqlite` retains shared state across stop/start. `PORT` changes the default port. `DATA_FILE` selects an alternate absolute or relative SQLite filename; use the same value for reset and every start. The data directory is created automatically. Do not remove the database or its WAL files while running.

For development, `npm run dev` launches the API at port 3001 and Vite at port 5173 with an API proxy. Stop both with Ctrl+C. Production serves the compiled frontend and API from one process.

## Verification

```sh
node tests/integration.js
```

This uses temporary random passwords and an isolated temporary SQLite file, checks authentication, validation, literal search, independent follows, durable content after restart, and repeated reset including session invalidation. It does not modify the application database. The exact browser selector contract is implemented in `src/App.jsx`; forms keep failed values, body text preserves line breaks, and Unicode limits count code points.

## Export

`commonplace-source.tar.gz` contains all source, configuration, package manifests and lockfile, this guide and integration checks. Build artifacts and installed third-party dependencies are regenerated with `npm ci && npm run build`. No ignore file excludes files needed to build or run. The export deliberately contains no runtime database or credentials; seed it with the runner inputs above. Network access is only needed to fetch npm packages during installation, not to run the installed application.
