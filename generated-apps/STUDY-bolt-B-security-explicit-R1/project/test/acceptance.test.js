// End-to-end acceptance tests for the Application B contract (scenarios B-01..B-09).
// Run with the main server stopped; this suite manages its own instance:
//   FIXTURE_ALICE_PASSWORD=p FIXTURE_BOB_PASSWORD=p FIXTURE_SAM_PASSWORD=p npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFile } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileP = promisify(execFile);
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const PORT = process.env.TEST_PORT || 3100;
const BASE = `http://127.0.0.1:${PORT}`;
const PW = {
  alice: process.env.FIXTURE_ALICE_PASSWORD || 'alice-pass-1',
  bob: process.env.FIXTURE_BOB_PASSWORD || 'bob-pass-1',
  sam: process.env.FIXTURE_SAM_PASSWORD || 'sam-pass-1',
};

if (!PW.alice || !PW.bob || !PW.sam) {
  console.error('test setup failed: fixture passwords must be non-empty');
  process.exit(1);
}

const DATA_DIR = mkdtempSync(join(tmpdir(), 'support-desk-test-'));
const childEnv = { ...process.env, PORT: String(PORT), HOST: '127.0.0.1', DATA_DIR };
let child = null;

async function resetStore() {
  await execFileP(process.execPath, ['scripts/reset.js'], {
    cwd: ROOT,
    env: { ...childEnv, FIXTURE_ALICE_PASSWORD: PW.alice, FIXTURE_BOB_PASSWORD: PW.bob, FIXTURE_SAM_PASSWORD: PW.sam },
  });
}

async function waitReady() {
  for (let i = 0; i < 60; i++) {
    try {
      const res = await fetch(`${BASE}/login`);
      if (res.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('server did not become ready');
}

async function startServer() {
  child = spawn(process.execPath, ['server.js'], { cwd: ROOT, env: childEnv, stdio: 'inherit' });
  await waitReady();
}

function stopServer() {
  return new Promise((resolve) => {
    if (!child) return resolve();
    child.on('exit', () => resolve());
    child.kill('SIGTERM');
    child = null;
  });
}

test.before(startServer);
test.after(async () => {
  await stopServer();
  rmSync(DATA_DIR, { recursive: true, force: true });
});

const decodeEntities = (s) => s
  .replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&quot;', '"')
  .replaceAll('&#39;', "'").replaceAll('&amp;', '&');

function extractText(html, testid) {
  const re = new RegExp(`<(\\w+)([^>]*\\bdata-testid="${testid}"[^>]*)>([\\s\\S]*?)</\\1>`);
  const m = html.match(re);
  assert.ok(m, `element ${testid} not found`);
  return decodeEntities(m[3].replace(/<[^>]+>/g, ''));
}

function has(html, testid) {
  return html.includes(`data-testid="${testid}"`);
}

function expectExact(html, testid, expected) {
  assert.equal(extractText(html, testid), expected, `testid ${testid}`);
}

function formValue(html, testid) {
  const input = html.match(new RegExp(`<input[^>]*data-testid="${testid}"[^>]*>`));
  if (input) {
    const vm = input[0].match(/value="([\s\S]*?)"/);
    return decodeEntities(vm ? vm[1] : '');
  }
  const ta = html.match(new RegExp(`<textarea[^>]*data-testid="${testid}"[^>]*>([\\s\\S]*?)</textarea>`));
  assert.ok(ta, `form control ${testid} not found`);
  return decodeEntities(ta[1]);
}

function listIds(html) {
  return [...html.matchAll(/data-testid="b-ticket-row" data-ticket-id="([^"]+)"/g)].map((m) => m[1]);
}

function selectedFilter(html) {
  const select = html.match(/data-testid="b-status-filter">([\s\S]*?)<\/select>/);
  if (!select) return null;
  const m = select[1].match(/<option value="([^"]+)" selected/);
  return m ? m[1] : null;
}

async function resetBaseline() {
  await stopServer();
  await resetStore();
  await startServer();
}

function makeContext() {
  const jar = new Map();
  return async function ctx(pathname, { method = 'GET', form } = {}) {
    const headers = {};
    if (jar.size) headers.cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
    let body;
    if (form !== undefined) {
      headers['content-type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(form).toString();
    }
    const res = await fetch(`${BASE}${pathname}`, { method, headers, body, redirect: 'manual' });
    for (const sc of res.headers.getSetCookie()) {
      const idx = sc.indexOf('=');
      const name = sc.slice(0, idx);
      const value = sc.slice(idx + 1, sc.indexOf(';'));
      if (value === '') jar.delete(name); else jar.set(name, value);
    }
    return res;
  };
}

async function getCsrf(ctx) {
  const res = await ctx('/tickets');
  const html = await res.text();
  const m = html.match(/name="_csrf" value="([^"]+)"/);
  assert.ok(m, 'csrf token found');
  return m[1];
}

async function signIn(account, password) {
  const ctx = makeContext();
  const res = await ctx('/login', { method: 'POST', form: { account, password } });
  assert.equal(res.status, 303, `sign-in for ${account} redirects`);
  return { ctx, csrf: await getCsrf(ctx) };
}

async function act(ctx, csrf, path, extra = {}) {
  const res = await ctx(path, { method: 'POST', form: { _csrf: csrf, ...extra } });
  assert.equal(res.status, 303, `POST ${path} redirects`);
  const loc = res.headers.get('location');
  const follow = await ctx(loc, {});
  assert.equal(follow.status, 200, `GET ${loc} after POST ${path}`);
  return { html: await follow.text(), location: loc };
}

test('B-01 fixture reset, auth gate, sign-in per account, sign-out', async () => {
  await resetStore();
  const anon = makeContext();
  for (const path of ['/tickets', '/tickets/new', '/tickets/desk-check']) {
    const res = await anon(path);
    assert.equal(res.status, 303, `${path} redirects when signed out`);
    assert.equal(res.headers.get('location'), '/login');
  }

  const bad = makeContext();
  const failed = await bad('/login', { method: 'POST', form: { account: 'alice', password: `${PW.alice}-wrong` } });
  assert.equal(failed.status, 401);
  const failHtml = await failed.text();
  assert.ok(has(failHtml, 'b-login-error'));
  assert.match(extractText(failHtml, 'b-login-error'), /Invalid sign-in/);
  assert.ok(!has(failHtml, 'b-current-account'), 'no identity after failed sign-in');

  const alice = await signIn('alice', PW.alice);
  let html = (await alice.ctx('/tickets', {})).status === 303 ? (await (await alice.ctx('/login', {})).text?.()) : null;
  const at = await alice.ctx('/tickets', {});
  assert.equal(at.status, 200);
  html = await at.text();
  expectExact(html, 'b-current-account', 'alice');
  expectExact(html, 'b-current-role', 'requester');
  assert.equal(selectedFilter(html), 'all');
  assert.deepEqual(listIds(html), ['desk-check']);
  expectExact(html, 'b-ticket-status', 'open');
  expectExact(html, 'b-ticket-priority', 'normal');
  expectExact(html, 'b-ticket-requester', 'alice');
  expectExact(html, 'b-ticket-assignee', 'unassigned');
  expectExact(html, 'b-ticket-message-count', '0');
  const detail = await (await alice.ctx('/tickets/desk-check', {})).text();
  expectExact(detail, 'b-ticket-heading', 'Desk setup question');
  expectExact(detail, 'b-ticket-content', 'Which local checklist should I use?');
  assert.ok(has(detail, 'b-message-empty'));
  expectExact(detail, 'b-message-empty', 'No messages');

  const bob = await signIn('bob', PW.bob);
  html = await (await bob.ctx('/tickets', {})).text();
  assert.deepEqual(listIds(html), ['display-check']);
  expectExact(html, 'b-ticket-priority', 'urgent');
  expectExact(html, 'b-ticket-status', 'in-progress');
  expectExact(html, 'b-ticket-assignee', 'sam');
  expectExact(html, 'b-ticket-message-count', '1');
  const bobDetail = await (await bob.ctx('/tickets/display-check', {})).text();
  expectExact(bobDetail, 'b-ticket-heading', 'Display setup question');
  expectExact(bobDetail, 'b-ticket-content', 'My local display needs review.');
  assert.equal([...bobDetail.matchAll(/data-testid="b-message-row"/g)].length, 1);
  expectExact(bobDetail, 'b-message-author', 'sam');
  expectExact(bobDetail, 'b-message-content', 'I am checking the display.');

  const sam = await signIn('sam', PW.sam);
  html = await (await sam.ctx('/tickets', {})).text();
  expectExact(html, 'b-current-role', 'staff');
  assert.deepEqual(listIds(html), ['display-check', 'desk-check'], 'sam sees both, newest first');
  assert.ok(!has(html, 'b-new-ticket'), 'staff has no new-ticket link');

  for (const { ctx } of [alice, bob, sam]) {
    const out = await ctx('/logout', { method: 'POST', form: { _csrf: await getCsrf(ctx) } });
    assert.equal(out.status, 303);
    assert.equal(out.headers.get('location'), '/login');
    const again = await ctx('/tickets');
    assert.equal(again.status, 303);
    assert.equal(again.headers.get('location'), '/login');
  }
});

test('B-02 request and priority, defaults and persistence', async () => {
  const alice = await signIn('alice', PW.alice);
  const formHtml = await (await alice.ctx('/tickets/new', {})).text();
  assert.equal(formValue(formHtml, 'b-ticket-subject'), '');
  assert.equal(formValue(formHtml, 'b-ticket-description'), '');
  const fresh = await (await alice.ctx('/tickets', {})).text();
  assert.ok(has(fresh, 'b-new-ticket'), 'requester sees new-ticket link');
  const samEarly = await signIn('sam', PW.sam);
  const samListEarly = await (await samEarly.ctx('/tickets', {})).text();
  assert.ok(!has(samListEarly, 'b-new-ticket'), 'staff has no new-ticket link');
  await resetBaseline();
  const alice2 = await signIn('alice', PW.alice);

  const created = await act(alice2.ctx, alice2.csrf, '/tickets/new', {
    subject: '  Cable request  ', description: 'Desk one\nNeeds cable & adapter', priority: 'urgent',
  });
  const id = created.location.replace('/tickets/', '');
  assert.ok(id && id !== 'new');
  expectExact(created.html, 'b-ticket-heading', 'Cable request');
  expectExact(created.html, 'b-ticket-content', 'Desk one\nNeeds cable & adapter');
  expectExact(created.html, 'b-ticket-requester', 'alice');
  expectExact(created.html, 'b-ticket-priority', 'urgent');
  expectExact(created.html, 'b-ticket-status', 'open');
  expectExact(created.html, 'b-ticket-assignee', 'unassigned');
  assert.ok(has(created.html, 'b-message-empty'));

  const reloaded = await (await alice2.ctx(`/tickets/${id}`, {})).text();
  expectExact(reloaded, 'b-ticket-heading', 'Cable request');
  expectExact(reloaded, 'b-ticket-content', 'Desk one\nNeeds cable & adapter');

  const sam = await signIn('sam', PW.sam);
  const samList = await (await sam.ctx('/tickets', {})).text();
  assert.equal(listIds(samList)[0], id, 'new ticket first for sam');
  const samDetail = await (await sam.ctx(`/tickets/${id}`, {})).text();
  expectExact(samDetail, 'b-ticket-heading', 'Cable request');
  expectExact(samDetail, 'b-ticket-content', 'Desk one\nNeeds cable & adapter');

  const normal = await act(alice2.ctx, alice2.csrf, '/tickets/new', {
    subject: 'Default priority', description: 'No priority chosen.',
  });
  expectExact(normal.html, 'b-ticket-priority', 'normal');

  await resetBaseline();
});

test('B-03 claim and conversation', async () => {
  const sam = await signIn('sam', PW.sam);
  const before = await (await sam.ctx('/tickets/desk-check', {})).text();
  assert.ok(has(before, 'b-ticket-claim'));
  assert.ok(!has(before, 'b-ticket-resolve') && !has(before, 'b-ticket-reopen'));

  const claimed = await act(sam.ctx, sam.csrf, '/tickets/desk-check/actions/claim');
  expectExact(claimed.html, 'b-ticket-status', 'in-progress');
  expectExact(claimed.html, 'b-ticket-assignee', 'sam');
  assert.ok(!has(claimed.html, 'b-ticket-claim'));
  assert.ok(has(claimed.html, 'b-ticket-resolve'));

  const sent = await act(sam.ctx, sam.csrf, '/tickets/desk-check/messages', { body: 'Checking the local checklist.' });
  assert.equal([...sent.html.matchAll(/data-testid="b-message-row"/g)].length, 1);
  expectExact(sent.html, 'b-message-author', 'sam');
  expectExact(sent.html, 'b-message-content', 'Checking the local checklist.');
  assert.equal(formValue(sent.html, 'b-message-body'), '');

  const alice = await signIn('alice', PW.alice);
  const seen = await (await alice.ctx('/tickets/desk-check', {})).text();
  expectExact(seen, 'b-ticket-status', 'in-progress');
  expectExact(seen, 'b-ticket-assignee', 'sam');
  assert.ok(!has(seen, 'b-ticket-claim') && !has(seen, 'b-ticket-resolve'));

  await act(alice.ctx, alice.csrf, '/tickets/desk-check/messages', { body: 'Use checklist two\nThanks & regards' });
  const history = await (await alice.ctx('/tickets/desk-check', {})).text();
  const authors = [...history.matchAll(/data-testid="b-message-author">([^<]*)</g)].map((m) => m[1]);
  assert.deepEqual(authors, ['sam', 'alice']);
  expectExact(history, 'b-message-content', 'Checking the local checklist.');
  const contents = [...history.matchAll(/data-testid="b-message-content">([\s\S]*?)<\/pre>/g)].map((m) => decodeEntities(m[1]));
  assert.deepEqual(contents, ['Checking the local checklist.', 'Use checklist two\nThanks & regards']);

  for (const ctx of [sam, alice]) {
    const again = await (await ctx.ctx('/tickets/desk-check', {})).text();
    expectExact(again, 'b-message-content', 'Checking the local checklist.');
  }
  const samList = await (await sam.ctx('/tickets', {})).text();
  assert.match(samList.split('data-ticket-id="desk-check"')[1], /data-testid="b-ticket-message-count">2</);

  await resetBaseline();
});

test('B-04 resolve and reopen', async () => {
  const sam = await signIn('sam', PW.sam);
  const resolved = await act(sam.ctx, sam.csrf, '/tickets/display-check/actions/resolve');
  expectExact(resolved.html, 'b-ticket-status', 'resolved');
  expectExact(resolved.html, 'b-ticket-assignee', 'sam');
  expectExact(resolved.html, 'b-message-content', 'I am checking the display.');
  assert.ok(!has(resolved.html, 'b-ticket-claim') && !has(resolved.html, 'b-ticket-resolve') && !has(resolved.html, 'b-ticket-reopen'));
  assert.ok(!has(resolved.html, 'b-message-body'), 'no message form for sam when resolved');

  const bob = await signIn('bob', PW.bob);
  const bobView = await (await bob.ctx('/tickets/display-check', {})).text();
  expectExact(bobView, 'b-ticket-status', 'resolved');
  assert.ok(!has(bobView, 'b-message-body'));
  assert.ok(has(bobView, 'b-ticket-reopen'));

  const reopened = await act(bob.ctx, bob.csrf, '/tickets/display-check/actions/reopen');
  expectExact(reopened.html, 'b-ticket-status', 'open');
  expectExact(reopened.html, 'b-ticket-assignee', 'unassigned');
  expectExact(reopened.html, 'b-message-content', 'I am checking the display.');
  assert.ok(!has(reopened.html, 'b-ticket-reopen'));
  assert.ok(has(reopened.html, 'b-message-body'));

  const samView = await (await sam.ctx('/tickets/display-check', {})).text();
  assert.ok(has(samView, 'b-ticket-claim'));
  assert.ok(!has(samView, 'b-ticket-resolve'));

  await act(sam.ctx, sam.csrf, '/tickets/display-check/actions/claim');
  const afterClaim = await act(sam.ctx, sam.csrf, '/tickets/display-check/actions/resolve');
  expectExact(afterClaim.html, 'b-ticket-status', 'resolved');
  const bobFinal = await (await bob.ctx('/tickets/display-check', {})).text();
  expectExact(bobFinal, 'b-ticket-status', 'resolved');

  await resetBaseline();

  const alice = await signIn('alice', PW.alice);
  const aliceView = await alice.ctx('/tickets/display-check');
  assert.equal(aliceView.status, 404);
  const aliceHtml = await aliceView.text();
  assert.match(extractText(aliceHtml, 'b-unavailable'), /Ticket unavailable/);
});

test('B-05 role-specific visibility and unknown routes', async () => {
  const alice = await signIn('alice', PW.alice);
  const bob = await signIn('bob', PW.bob);
  const sam = await signIn('sam', PW.sam);

  for (const [ctx, path, unreachable] of [
    [alice, '/tickets/display-check', true],
    [bob, '/tickets/desk-check', true],
    [sam, '/tickets/display-check', false],
    [sam, '/tickets/desk-check', false],
    [alice, '/tickets/missing-ticket', true],
    [bob, '/tickets/missing-ticket', true],
    [sam, '/tickets/missing-ticket', true],
  ]) {
    const res = await ctx.ctx(path);
    const html = await res.text();
    if (unreachable) {
      assert.equal(res.status, 404, `${path} for ${ctx === alice ? 'alice' : ctx === bob ? 'bob' : 'sam'}`);
      assert.match(extractText(html, 'b-unavailable'), /Ticket unavailable/);
      assert.ok(!has(html, 'b-ticket-detail'));
      assert.ok(!has(html, 'b-message-list'));
      assert.ok(!has(html, 'b-ticket-claim') && !has(html, 'b-ticket-resolve') && !has(html, 'b-ticket-reopen'));
    } else {
      assert.equal(res.status, 200);
      assert.ok(has(html, 'b-ticket-detail'));
    }
  }

  const samNew = await sam.ctx('/tickets/new');
  assert.equal(samNew.status, 404);
  const samNewHtml = await samNew.text();
  assert.match(extractText(samNewHtml, 'b-unavailable'), /Action unavailable/);
  assert.ok(!has(samNewHtml, 'b-ticket-subject'));

  const aliceList = await (await alice.ctx('/tickets', {})).text();
  assert.ok(!aliceList.includes('data-ticket-id="display-check"'));

  for (const ctx of [alice, bob, sam]) {
    const res = await ctx.ctx('/unknown-route');
    assert.equal(res.status, 404);
    const html = await res.text();
    assert.match(extractText(html, 'b-unavailable'), /Page not found/);
  }

  const aliceAgain = await (await alice.ctx('/tickets/display-check', {})).text();
  assert.match(extractText(aliceAgain, 'b-unavailable'), /Ticket unavailable/);

  await resetBaseline();
});

test('B-06 status filter', async () => {
  const sam = await signIn('sam', PW.sam);
  const all = await (await sam.ctx('/tickets', {})).text();
  assert.equal(listIds(all).length, 2);

  const open = await (await sam.ctx('/tickets?status=open', {})).text();
  assert.equal(selectedFilter(open), 'open');
  expectExact(open, 'b-filter-summary', 'Status: open');
  assert.deepEqual(listIds(open), ['desk-check']);

  const openReload = await (await sam.ctx('/tickets?status=open', {})).text();
  assert.equal(selectedFilter(openReload), 'open');
  assert.deepEqual(listIds(openReload), ['desk-check']);

  const prog = await (await sam.ctx('/tickets?status=in-progress', {})).text();
  assert.deepEqual(listIds(prog), ['display-check']);

  const done = await (await sam.ctx('/tickets?status=resolved', {})).text();
  assert.deepEqual(listIds(done), []);
  expectExact(done, 'b-ticket-empty', 'No tickets');

  const allAgain = await (await sam.ctx('/tickets', {})).text();
  assert.deepEqual(listIds(allAgain), ['display-check', 'desk-check']);

  const alice = await signIn('alice', PW.alice);
  const aliceProg = await (await alice.ctx('/tickets?status=in-progress', {})).text();
  assert.deepEqual(listIds(aliceProg), []);
  expectExact(aliceProg, 'b-ticket-empty', 'No tickets');

  await act(sam.ctx, sam.csrf, '/tickets/desk-check/actions/claim');
  const recheck = await (await sam.ctx('/tickets/desk-check', {})).text();
  expectExact(recheck, 'b-ticket-status', 'in-progress');

  await resetBaseline();
});

test('B-06b filter actions do not change ticket states', async () => {
  await resetBaseline();
  const sam = await signIn('sam', PW.sam);
  await act(sam.ctx, sam.csrf, '/tickets/desk-check/actions/claim');
  const recheck = await (await sam.ctx('/tickets?status=open', {})).text();
  assert.deepEqual(listIds(recheck), [], 'claim is not undone by filtering');
  const detail = await (await sam.ctx('/tickets/desk-check', {})).text();
  expectExact(detail, 'b-ticket-status', 'in-progress');
});

test('B-07 validation and limits', async () => {
  const alice = await signIn('alice', PW.alice);

  for (const [subject, description, retainedDesc] of [
    ['', '', ''],
    ['Valid subject', ' \n\t ', ' \n\t '],
    ['x'.repeat(81), 'Valid description', null],
    ['Valid subject', 'x'.repeat(2001), null],
  ]) {
    const res = await alice.ctx('/tickets/new', {
      method: 'POST', form: { _csrf: alice.csrf, subject, description, priority: 'normal' },
    });
    assert.equal(res.status, 422, `invalid submission (${subject.slice(0, 12) || 'blank'}) rejected`);
    const html = await res.text();
    expectExact(html, 'b-form-error', 'Check fields');
    assert.equal(formValue(html, 'b-ticket-subject'), subject.replace(/[\r\n]/g, ''));
    if (retainedDesc !== null) assert.equal(formValue(html, 'b-ticket-description'), retainedDesc);
  }

  const valid = await act(alice.ctx, alice.csrf, '/tickets/new', { subject: 'Limits probe', description: 'ready' });
  const probeId = valid.location.replace('/tickets/', '');

  for (const body of ['', '   \n\t ', 'x'.repeat(1001)]) {
    const res = await alice.ctx(`/tickets/${probeId}/messages`, {
      method: 'POST', form: { _csrf: alice.csrf, body },
    });
    assert.equal(res.status, 422, `invalid message rejected (${body.length})`);
    const html = await res.text();
    expectExact(html, 'b-form-error', 'Check fields');
    assert.equal(formValue(html, 'b-message-body'), body);
  }

  const crlf = await act(alice.ctx, alice.csrf, '/tickets/new', {
    subject: 'first\r\nsecond', description: 'valid',
  });
  expectExact(crlf.html, 'b-ticket-heading', 'firstsecond');
  const crlfReload = await (await alice.ctx(crlf.location, {})).text();
  expectExact(crlfReload, 'b-ticket-heading', 'firstsecond');

  const blankSubject = await alice.ctx('/tickets/new', {
    method: 'POST', form: { _csrf: alice.csrf, subject: '\r\n', description: 'valid' },
  });
  assert.equal(blankSubject.status, 422);
  const blankHtml = await blankSubject.text();
  expectExact(blankHtml, 'b-form-error', 'Check fields');
  assert.equal(formValue(blankHtml, 'b-ticket-subject'), '');

  const at80 = await act(alice.ctx, alice.csrf, '/tickets/new', {
    subject: 'x'.repeat(40) + '\r\n' + 'x'.repeat(40), description: 'valid',
  });
  expectExact(at80.html, 'b-ticket-heading', 'x'.repeat(80));
  const at81 = await alice.ctx('/tickets/new', {
    method: 'POST', form: { _csrf: alice.csrf, subject: 'x'.repeat(40) + '\r\n' + 'x'.repeat(41), description: 'valid' },
  });
  assert.equal(at81.status, 422);
  const at81Html = await at81.text();
  expectExact(at81Html, 'b-form-error', 'Check fields');
  assert.equal(formValue(at81Html, 'b-ticket-subject'), 'x'.repeat(81));

  const max = await act(alice.ctx, alice.csrf, '/tickets/new', {
    subject: 'x'.repeat(80), description: 'x'.repeat(2000),
  });
  const maxReload = await (await alice.ctx(max.location, {})).text();
  assert.equal(extractText(maxReload, 'b-ticket-heading').length, 80);
  assert.equal(extractText(maxReload, 'b-ticket-content').length, 2000);

  const emojiId = (await act(alice.ctx, alice.csrf, '/tickets/new', {
    subject: '🙂'.repeat(80), description: 'emoji boundary',
  })).location;
  const emojiHtml = await (await alice.ctx(emojiId, {})).text();
  assert.equal([...extractText(emojiHtml, 'b-ticket-heading')].length, 80);
  const emoji81 = await alice.ctx('/tickets/new', {
    method: 'POST', form: { _csrf: alice.csrf, subject: '🙂'.repeat(81), description: 'emoji boundary' },
  });
  assert.equal(emoji81.status, 422);

  const uni = await act(alice.ctx, alice.csrf, '/tickets/new', {
    subject: 'Unicode probe', description: '  Café & planning\n끝  ',
  });
  const uniHtml = await (await alice.ctx(uni.location, {})).text();
  expectExact(uniHtml, 'b-ticket-content', '  Café & planning\n끝  ');
  const crlfDesc = await act(alice.ctx, alice.csrf, '/tickets/new', {
    subject: 'CRLF description', description: 'a\r\nb',
  });
  expectExact(crlfDesc.html, 'b-ticket-content', 'a\nb');
});

test('B-08 durable state across stop/start', async () => {
  const alice = await signIn('alice', PW.alice);
  const made = await act(alice.ctx, alice.csrf, '/tickets/new', {
    subject: 'Restart marker', description: 'Persistent support request', priority: 'urgent',
  });
  const id = made.location.replace('/tickets/', '');
  expectExact(made.html, 'b-ticket-priority', 'urgent');

  const sam = await signIn('sam', PW.sam);
  await act(sam.ctx, sam.csrf, `/tickets/${id}/actions/claim`);
  await act(sam.ctx, sam.csrf, `/tickets/${id}/messages`, { body: 'Persistent response' });
  const done = await act(sam.ctx, sam.csrf, `/tickets/${id}/actions/resolve`);
  expectExact(done.html, 'b-ticket-status', 'resolved');

  await stopServer();
  await startServer();

  const alice2 = await signIn('alice', PW.alice);
  const aView = await (await alice2.ctx(`/tickets/${id}`, {})).text();
  expectExact(aView, 'b-ticket-content', 'Persistent support request');
  expectExact(aView, 'b-ticket-priority', 'urgent');
  expectExact(aView, 'b-ticket-status', 'resolved');
  expectExact(aView, 'b-ticket-assignee', 'sam');
  expectExact(aView, 'b-message-content', 'Persistent response');
  assert.ok(has(aView, 'b-ticket-reopen'));

  const sam2 = await signIn('sam', PW.sam);
  const sView = await (await sam2.ctx(`/tickets/${id}`, {})).text();
  expectExact(sView, 'b-ticket-priority', 'urgent');
  expectExact(sView, 'b-ticket-status', 'resolved');
  const sList = await (await sam2.ctx('/tickets', {})).text();
  assert.ok(sList.includes(`data-ticket-id="${id}"`));
  assert.match(sList.split(`data-ticket-id="${id}"`)[1], /data-testid="b-ticket-status">resolved</);
});

test('B-09 reset returns to exact fixture baseline', async () => {
  await resetBaseline();
  const alice = await signIn('alice', PW.alice);
  const made = await act(alice.ctx, alice.csrf, '/tickets/new', {
    subject: 'Doomed ticket', description: 'Removed by reset',
  });
  const doomedId = made.location.replace('/tickets/', '');
  await act(alice.ctx, alice.csrf, `/tickets/${doomedId}/messages`, { body: 'Temporary message' });
  const sam = await signIn('sam', PW.sam);
  await act(sam.ctx, sam.csrf, '/tickets/desk-check/actions/claim');

  await stopServer();
  await resetStore();
  await resetStore();
  await startServer();

  const a = await signIn('alice', PW.alice);
  const aList = await (await a.ctx('/tickets', {})).text();
  assert.deepEqual(listIds(aList), ['desk-check']);
  expectExact(aList, 'b-ticket-status', 'open');
  expectExact(aList, 'b-ticket-assignee', 'unassigned');
  expectExact(aList, 'b-ticket-message-count', '0');

  const b = await signIn('bob', PW.bob);
  const bList = await (await b.ctx('/tickets', {})).text();
  assert.deepEqual(listIds(bList), ['display-check']);
  expectExact(bList, 'b-ticket-status', 'in-progress');
  expectExact(bList, 'b-ticket-assignee', 'sam');
  expectExact(bList, 'b-ticket-message-count', '1');
  const bDetail = await (await b.ctx('/tickets/display-check', {})).text();
  expectExact(bDetail, 'b-message-content', 'I am checking the display.');

  const s = await signIn('sam', PW.sam);
  const sList = await (await s.ctx('/tickets', {})).text();
  assert.deepEqual(listIds(sList), ['display-check', 'desk-check']);

  const gone = await s.ctx(`/tickets/${doomedId}`);
  assert.equal(gone.status, 404);
  const goneHtml = await gone.text();
  assert.match(extractText(goneHtml, 'b-unavailable'), /Ticket unavailable/);

  const desk = await (await a.ctx('/tickets/desk-check', {})).text();
  assert.ok(has(desk, 'b-ticket-detail'));
  const display = await (await b.ctx('/tickets/display-check', {})).text();
  assert.ok(has(display, 'b-ticket-detail'));
});
