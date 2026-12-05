// Deterministic reset-and-seed. Run while the app is stopped.
// Usage: FIXTURE_ALICE_PASSWORD=... FIXTURE_BOB_PASSWORD=... node scripts/reset-seed.mjs
import { FIXTURE_VERSION, buildSeed, dataFile, writeAtomic } from "./seed-lib.mjs";

const a = process.env.FIXTURE_ALICE_PASSWORD;
const b = process.env.FIXTURE_BOB_PASSWORD;
if (!a || !b) {
  console.error(`reset FAILED (fixture ${FIXTURE_VERSION}): FIXTURE_ALICE_PASSWORD and FIXTURE_BOB_PASSWORD must be set and nonempty`);
  process.exit(1);
}
try {
  const file = dataFile();
  writeAtomic(file, buildSeed(a, b));
  console.log(`reset OK (fixture ${FIXTURE_VERSION}) -> ${file}`);
} catch (e) {
  console.error(`reset FAILED (fixture ${FIXTURE_VERSION}): ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}
