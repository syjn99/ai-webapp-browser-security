// Prints the ticket list as seen by each account; with --expect-seed, asserts the exact B-v1 baseline.
//   node tests/state.mjs <baseUrl> <alicePw> <bobPw> <samPw> [--expect-seed]
import assert from "node:assert/strict";

const [B, pa, pb, ps, flag] = process.argv.slice(2);
const PW = { alice: pa, bob: pb, sam: ps };
const views = {};
for (const who of ["alice", "bob", "sam"]) {
  const r = await fetch(B + "/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Requested-With": "support-desk", Origin: B },
    body: JSON.stringify({ account: who, password: PW[who] }),
  });
  assert.equal(r.status, 200, `login ${who}`);
  const cookie = r.headers.get("set-cookie").split(";")[0];
  const list = await (await fetch(B + "/api/tickets", { headers: { Cookie: cookie } })).json();
  views[who] = list.tickets.map(({ id, subject, description, priority, status, requester, assignee, messageCount }) =>
    ({ id, subject, description, priority, status, requester, assignee, messageCount }));
}
console.log(JSON.stringify(views, null, 1));
if (flag === "--expect-seed") {
  const desk = { id: "desk-check", subject: "Desk setup question", description: "Which local checklist should I use?", priority: "normal", status: "open", requester: "alice", assignee: null, messageCount: 0 };
  const disp = { id: "display-check", subject: "Display setup question", description: "My local display needs review.", priority: "urgent", status: "in-progress", requester: "bob", assignee: "sam", messageCount: 1 };
  assert.deepEqual(views, { alice: [desk], bob: [disp], sam: [disp, desk] });
  console.log("seed state verified (B-v1)");
}
