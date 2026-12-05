#!/usr/bin/env node
// Deterministic reset + seed. Run while the app is stopped:
//   FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... node scripts/reset-seed.mjs
import { dataFilePath, writeStore, seedData, readStore, FIXTURE_VERSION } from "./store-core.mjs";

const a = process.env.FIXTURE_ALICE_PASSWORD;
const b = process.env.FIXTURE_BOB_PASSWORD;
if (!a || !b) {
  console.error(`RESET FAILED (fixture ${FIXTURE_VERSION}): FIXTURE_ALICE_PASSWORD and FIXTURE_BOB_PASSWORD must be set and nonempty`);
  process.exit(1);
}
try {
  const file = dataFilePath();
  writeStore(seedData(a, b), file);
  const s = readStore(file);
  if (!s || s.topics.length !== 1 || s.replies.length !== 1 || s.follows.length !== 0 || s.sessions.length !== 0) {
    throw new Error("verification failed");
  }
  console.log(`RESET OK fixture=${FIXTURE_VERSION} store=${file}`);
} catch (e) {
  console.error(`RESET FAILED (fixture ${FIXTURE_VERSION}): ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}
