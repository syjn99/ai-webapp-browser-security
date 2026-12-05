import { readPasswords } from '../server/store';
import { resetFixture } from '../server/logic';

// Reset-and-seed command. Operates on the local data store while the
// application is stopped. Run with identical fixture inputs to get the same
// baseline rather than duplicate rows. Fixture passwords are supplied at
// runtime; missing inputs cause failure.

const FIXTURE_VERSION = 'A-v1';

const alicePassword = process.env.FIXTURE_ALICE_PASSWORD;
const bobPassword = process.env.FIXTURE_BOB_PASSWORD;

if (!alicePassword || !bobPassword) {
  console.error(
    'Reset failed: both FIXTURE_ALICE_PASSWORD and FIXTURE_BOB_PASSWORD must be set to nonempty synthetic passwords.'
  );
  process.exit(1);
}

const existing = readPasswords().filter(
  (r) => r.memberId !== 'alice' && r.memberId !== 'bob'
);

resetFixture(
  [...existing, { memberId: 'alice', password: alicePassword }, { memberId: 'bob', password: bobPassword }],
  FIXTURE_VERSION
);
