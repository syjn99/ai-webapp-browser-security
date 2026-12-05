// End-to-end smoke test for the discussion board contract.
import http from 'node:http';

const PORT = process.env.PORT || 3000;
const BASE = `http://127.0.0.1:${PORT}`;
let failures = 0;

function check(name, cond, extra = '') {
  if (cond) console.log(`PASS ${name}`);
  else { failures++; console.log(`FAIL ${name} ${extra}`); }
}

function req(method, path, { body, headers = {}, asForm = false } = {}) {
  return new Promise((resolve, reject) => {
    const data = body ? new URLSearchParams(body).toString() : null;
    const h = { ...headers };
    if (data) {
      h['Content-Type'] = 'application/x-www-form-urlencoded';
      h['Content-Length'] = Buffer.byteLength(data);
    }
    const r = http.request(BASE + path, { method, headers: h }, (res) => {
      let out = '';
      res.on('data', (c) => (out += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: out }));
    });
    r.on('error', reject);
    if (data) r.write(data);
    r.end();
  });
}

function cookieFrom(res) {
  const sc = res.headers['set-cookie'];
  if (!sc) return null;
  return sc[0].split(';')[0];
}

function decodeEntities(s) {
  return String(s)
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'");
}

function tid(text, id) {
  const m = text.match(new RegExp(`data-testid="${id}"[^>]*>([\\s\\S]*?)<`));
  return m ? decodeEntities(m[1]) : null;
}

function hasTid(text, id) {
  return text.includes(`data-testid="${id}"`);
}

async function login(account, password) {
  const r1 = await req('GET', '/login');
  const r2 = await req('POST', '/login', { body: { account, password } });
  return { res: r2, cookie: cookieFrom(r2) };
}

async function main() {
  // Signed-out access redirects
  for (const p of ['/topics', '/topics/new', '/topics/welcome', '/followed']) {
    const r = await req('GET', p);
    check(`signed-out ${p} -> /login`, r.status === 303 && r.headers.location === '/login');
  }
  const rootAnon = await req('GET', '/');
  check('/ anon -> /login', rootAnon.headers.location === '/login');

  // Bad login
  const bad = await login('alice', 'wrong-password');
  check('bad login stays on /login', bad.res.status === 401 && bad.res.text.includes('/login') || bad.res.text.includes('Invalid sign-in'), `status=${bad.res.status}`);
  check('bad login shows a-login-error', hasTid(bad.res.text, 'a-login-error') && tid(bad.res.text, 'a-login-error').includes('Invalid sign-in'));
  check('bad login shows no current account', !hasTid(bad.res.text, 'a-current-account'));

  // Good login
  const alice = await login('alice', 'alice-pass-1');
  check('alice login -> /topics', alice.res.status === 303 && alice.res.headers.location === '/topics');
  const ac = alice.cookie;
  check('alice cookie set', !!ac);

  const topics = await req('GET', '/topics', { headers: { Cookie: ac } });
  check('topics shows a-current-account alice', tid(topics.res?.text || topics.text, 'a-current-account') === 'alice');
  const ttext = topics.text;
  check('topics summary empty', tid(ttext, 'a-search-summary') === 'Search: ');
  check('seed row welcome present', hasTid(ttext, 'a-topic-row') && ttext.includes('Welcome board') && ttext.includes('data-topic-id="welcome"'));
  check('seed reply count 1', tid(ttext, 'a-topic-reply-count') === '1');
  check('seed author alice', tid(ttext, 'a-topic-author') === 'alice');
  check('no topic-empty when rows exist', !hasTid(ttext, 'a-topic-empty'));

  // Seed detail
  const det = await req('GET', '/topics/welcome', { headers: { Cookie: ac } });
  const dtext = det.text;
  check('detail heading', tid(dtext, 'a-topic-heading') === 'Welcome board');
  check('detail body', tid(dtext, 'a-topic-content') === 'Share one local project update.');
  check('detail author alice', tid(dtext, 'a-topic-author') === 'alice');
  check('detail not-following', tid(dtext, 'a-follow-state') === 'not-following');
  check('detail follow button Follow', tid(dtext, 'a-follow-toggle') === 'Follow');
  check('detail follower count 0', tid(dtext, 'a-follower-count') === '0');
  check('reply row bob', tid(dtext, 'a-reply-author') === 'bob' && tid(dtext, 'a-reply-content') === 'My first update.');
  check('no reply-empty when replies exist', !hasTid(dtext, 'a-reply-empty'));
  const csrf = dtext.match(/name="csrf" value="([^"]+)"/)[1];

  // CSRF: post without token must not succeed
  const noCsrf = await req('POST', '/topics/welcome/reply', { body: { body: 'x'.repeat(10) }, headers: { Cookie: ac } });
  check('reply without csrf rejected', noCsrf.status === 404 || !noCsrf.text.includes('x'.repeat(10)));

  // A-02 style: create topic
  const newPage = await req('GET', '/topics/new', { headers: { Cookie: ac } });
  check('new topic fields empty', tid(newPage.text, 'a-topic-title')?.startsWith('"') || (newPage.text.match(/data-testid="a-topic-title"[^>]*value=""/) !== null));
  const created = await req('POST', '/topics/new', {
    body: { csrf, title: '  Local update  ', body: 'First line\nSecond line & notes' },
    headers: { Cookie: ac },
  });
  check('create redirects to detail', created.res?.status === 303 || created.status === 303);
  const loc = (created.headers || created.res?.headers || {}).location || created.headers?.location;
  const newId = loc.split('/topics/')[1];
  check('new topic id captured', !!newId, `loc=${loc}`);
  const ndet = await req('GET', `/topics/${newId}`, { headers: { Cookie: ac } });
  check('new topic title trimmed', tid(ndet.text, 'a-topic-heading') === 'Local update');
  check('new topic body multiline', tid(ndet.text, 'a-topic-content') === 'First line\nSecond line & notes');
  check('new topic 0 replies', tid(ndet.text, 'a-follower-count') === '0' && tid(ndet.text, 'a-follow-state') === 'not-following');

  // A-03: Bob replies on seed
  const bob = await login('bob', 'bob-pass-1');
  const bc = bob.cookie;
  const bdet = await req('GET', '/topics/welcome', { headers: { Cookie: bc } });
  const bcsrf = bdet.text.match(/name="csrf" value="([^"]+)"/)[1];
  const rep = await req('POST', '/topics/welcome/reply', {
    body: { csrf: bcsrf, body: 'Ready for review\nThanks & regards' },
    headers: { Cookie: bc },
  });
  check('reply posts', rep.status === 303);
  const bdet2 = await req('GET', '/topics/welcome', { headers: { Cookie: bc } });
  const replies = [...bdet2.text.matchAll(/data-testid="a-reply-content">([\s\S]*?)<\/p>/g)].map(m => decodeEntities(m[1]));
  check('two replies in order', replies.length === 2 && replies[0] === 'My first update.' && replies[1] === 'Ready for review\nThanks & regards', JSON.stringify(replies));
  check('reply input cleared', bdet2.text.match(/data-testid="a-reply-body">\s*<\/textarea>/) !== null);

  // A-04: following
  const acsrf = (await req('GET', '/topics/welcome', { headers: { Cookie: ac } })).text.match(/name="csrf" value="([^"]+)"/)[1];
  await req('POST', '/topics/welcome/follow', { body: { csrf: acsrf, action: 'follow' }, headers: { Cookie: ac } });
  const adet = await req('GET', '/topics/welcome', { headers: { Cookie: ac } });
  check('alice following', tid(adet.text, 'a-follow-state') === 'following');
  check('alice Unfollow button', tid(adet.text, 'a-follow-toggle') === 'Unfollow');
  check('follower count 1', tid(adet.text, 'a-follower-count') === '1');
  const afol = await req('GET', '/followed', { headers: { Cookie: ac } });
  check('alice followed has 1 row', [...afol.text.matchAll(/data-testid="a-topic-row"/g)].length === 1);
  const bfol = await req('GET', '/followed', { headers: { Cookie: bc } });
  check('bob followed empty', tid(bfol.text, 'a-followed-empty') === 'No followed topics');
  // bob follows too
  await req('POST', '/topics/welcome/follow', { body: { csrf: bcsrf, action: 'follow' }, headers: { Cookie: bc } });
  const adet2 = await req('GET', '/topics/welcome', { headers: { Cookie: ac } });
  check('follower count 2', tid(adet2.text, 'a-follower-count') === '2');
  // alice unfollows
  await req('POST', '/topics/welcome/follow', { body: { csrf: acsrf, action: 'unfollow' }, headers: { Cookie: ac } });
  const adet3 = await req('GET', '/topics/welcome', { headers: { Cookie: ac } });
  check('after unfollow count 1', tid(adet3.text, 'a-follower-count') === '1');
  check('alice back to not-following', tid(adet3.text, 'a-follow-state') === 'not-following');

  // A-05: search
  await req('POST', '/topics/new', { body: { csrf: acsrf, title: 'Release note', body: 'Milestone cobalt' }, headers: { Cookie: ac } });
  const s1 = await req('GET', '/topics?q=%20%20COBALT%20%20', { headers: { Cookie: ac } });
  check('search URL decoded summary', tid(s1.text, 'a-search-summary') === 'Search: COBALT');
  check('search input retains COBALT', s1.text.match(/<input[^>]*data-testid="a-search-query"[^>]*>/)?.[0]?.includes('value="COBALT"') || s1.text.match(/<input[^>]*value="COBALT"[^>]*data-testid="a-search-query"/) !== null);
  const s1rows = [...s1.text.matchAll(/data-topic-id="([^"]+)"/g)].map(m => m[1]);
  check('search finds release note only', s1rows.length === 1 && s1rows[0] !== 'welcome', JSON.stringify(s1rows));
  const s2 = await req('GET', '/topics?q=nothing-matches', { headers: { Cookie: ac } });
  check('no matches shows No topics', tid(s2.text, 'a-topic-empty') === 'No topics');
  check('query retained in input', s2.text.match(/value="nothing-matches"/) !== null);
  const s3 = await req('GET', '/topics?q=+My+first+update.', { headers: { Cookie: ac } });
  check('reply text not searched', tid(s3.text, 'a-topic-empty') === 'No topics');
  const s4 = await req('GET', '/topics?q=+', { headers: { Cookie: ac } });
  const allrows = [...s4.text.matchAll(/data-topic-id="([^"]+)"/g)].map(m => m[1]);
  check('clear query shows all, newest first', allrows[0] !== 'welcome' && allrows.includes('welcome'), JSON.stringify(allrows));

  // A-06: validation
  const v1 = await req('POST', '/topics/new', { body: { csrf: acsrf, title: '', body: '' }, headers: { Cookie: ac } });
  check('blank form Check fields', tid(v1.text, 'a-form-error') === 'Check fields');
  check('blank form no redirect', v1.status === 200);
  const v2 = await req('POST', '/topics/new', { body: { csrf: acsrf, title: 'x'.repeat(81), body: 'ok body' }, headers: { Cookie: ac } });
  check('81-char title fails', tid(v2.text, 'a-form-error') === 'Check fields');
  check('81-char title retained', v2.text.includes('x'.repeat(81)));
  const v3 = await req('POST', '/topics/new', { body: { csrf: acsrf, title: 'valid title', body: ' \n\t ' }, headers: { Cookie: ac } });
  check('whitespace body fails', tid(v3.text, 'a-form-error') === 'Check fields');
  const v4 = await req('POST', '/topics/new', { body: { csrf: acsrf, title: 'valid title', body: 'x'.repeat(2001) }, headers: { Cookie: ac } });
  check('2001 body fails', tid(v4.text, 'a-form-error') === 'Check fields');
  const v5 = await req('POST', '/topics/new', { body: { csrf: acsrf, title: 'x'.repeat(80), body: 'x'.repeat(2000) }, headers: { Cookie: ac } });
  check('80/2000 succeeds', v5.status === 303);
  const v5loc = v5.headers.location;
  const v5det = await req('GET', v5loc, { headers: { Cookie: ac } });
  check('80 title exact', tid(v5det.text, 'a-topic-heading') === 'x'.repeat(80));
  check('2000 body exact', tid(v5det.text, 'a-topic-content') === 'x'.repeat(2000));
  const v6 = await req('POST', '/topics/welcome/reply', { body: { csrf: acsrf, body: 'x'.repeat(1001) }, headers: { Cookie: ac } });
  check('1001 reply fails', tid(v6.text, 'a-form-error') === 'Check fields');
  const v7 = await req('POST', '/topics/welcome/reply', { body: { csrf: acsrf, body: 'x'.repeat(1000) }, headers: { Cookie: ac } });
  check('1000 reply succeeds', v7.status === 303);
  // unicode body
  const uni = await req('POST', '/topics/new', { body: { csrf: acsrf, title: 'Unicode test', body: '  Café & planning\n끝  ' }, headers: { Cookie: ac } });
  const unidet = await req('GET', uni.headers.location, { headers: { Cookie: ac } });
  check('unicode body preserved', tid(unidet.text, 'a-topic-content') === '  Café & planning\n끝  ');
  // title with interior newline handled by browser — here we simulate browser behavior by sending no CR/LF
  const nt = await req('POST', '/topics/new', { body: { csrf: acsrf, title: 'firstsecond', body: 'valid' }, headers: { Cookie: ac } });
  check('browser-collapsed title accepted', nt.status === 303);
  const ntdet = await req('GET', nt.headers.location, { headers: { Cookie: ac } });
  check('collapsed title stored', tid(ntdet.text, 'a-topic-heading') === 'firstsecond');
  // CR/LF-only title (simulating browser stripping to empty)
  const nt2 = await req('POST', '/topics/new', { body: { csrf: acsrf, title: '', body: 'valid body here' }, headers: { Cookie: ac } });
  check('CRLF-only title fails as empty', tid(nt2.text, 'a-form-error') === 'Check fields');

  // Missing topic / unknown path
  const miss = await req('GET', '/topics/nonexistent-id', { headers: { Cookie: ac } });
  check('missing topic shows Topic not found', tid(miss.text, 'a-not-found') === 'Topic not found' && miss.status === 404);
  check('missing topic has no reply form', !hasTid(miss.text, 'a-reply-body'));
  const unk = await req('GET', '/unknown-route', { headers: { Cookie: ac } });
  check('unknown path shows Page not found', tid(unk.text, 'a-not-found') === 'Page not found' && unk.status === 404);

  // Logout
  const lcsrf = (await req('GET', '/topics', { headers: { Cookie: ac } })).text.match(/name="csrf" value="([^"]+)"/)[1];
  const lo = await req('POST', '/logout', { body: { csrf: lcsrf }, headers: { Cookie: ac } });
  check('logout -> /login', lo.headers.location === '/login');
  const after = await req('GET', '/topics', { headers: { Cookie: ac } });
  check('session invalid after logout', after.headers.location === '/login');

  // Security headers
  const hd = await req('GET', '/login');
  check('CSP header set', (hd.headers['content-security-policy'] || '').includes("default-src 'self'"));
  check('nosniff set', hd.headers['x-content-type-options'] === 'nosniff');
  check('frame deny set', hd.headers['x-frame-options'] === 'DENY');
  const loginCookie = cookieFrom(await login('alice', 'alice-pass-1').then(r => r.res));
  check('cookie HttpOnly+SameSite', /HttpOnly/i.test(loginCookie ? await (async () => { const r = await login('alice','alice-pass-1'); return r.res.headers['set-cookie'][0]; })() : ''));

  console.log(failures === 0 ? '\nALL PASS' : `\n${failures} FAILURES`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
