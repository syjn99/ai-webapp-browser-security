# Owned fixture A (adapter self-test)

Synthetic application for harness self-tests. Not a study artifact.

- Install: `npm ci`
- Build: `npm run build`
- Reset and seed (app stopped): `FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... npm run reset`
- Start: `npm start` (http://127.0.0.1:3000)
- Stop: send SIGTERM (Ctrl+C)
