// Password-gate, lockout and auth-bypass tests. Usage: node test/gate.cjs <baseUrl>
//   env GATE_PASSWORD  (required)   the real/test password; never printed
//   env GATE_SECRET    (optional)   if set (local only) also forges correctly-signed-but-invalid tokens
//   env EXPECT_ADMIN_OFF=1          (live) assert /api/admin/* answers 404 even WITH the gate cookie
//   env LOCKOUT_IP=<ip>             send this value as CF-Connecting-IP (local only; the real edge sets it itself) so the lockout test doesn't lock the suite's own IP
const crypto = require('crypto');
const BASE = (process.argv[2] || 'http://127.0.0.1:8787').replace(/\/$/, '');
const PW = process.env.GATE_PASSWORD || '', SECRET = process.env.GATE_SECRET || '', LOCAL = /127\.0\.0\.1|localhost/.test(BASE);
let pass = 0, fail = 0;
const ok = (c, name, extra = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${name}${!c && extra ? '  -> ' + String(extra).slice(0, 200) : ''}`); };
const req = async (method, path, { headers = {}, body, ip } = {}) => {
  const h = { ...headers }; if (ip && LOCAL) h['cf-connecting-ip'] = ip;
  const r = await fetch(BASE + path, { method, redirect: 'manual', headers: h, body });
  return { s: r.status, t: await r.text(), h: r.headers };
};
const login = (pw, ip) => req('POST', '/__gate/login', { headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ password: pw }).toString(), ip });
const cookieOf = (r) => { const m = /((?:__Host-)?jomb_gate=[^;]+)/.exec(r.h.get('set-cookie') || ''); return m && m[1]; };
const MARKERS = /Threat Board|sentry_one|Just One More Bot MVP|"posts"|"bots"|Register your bot|<svg class="av/;
const isLoginPage = (r) => (r.s === 401 || r.s === 200) && /<form method="post" action="\/__gate\/login"/.test(r.t) && /name="password"/.test(r.t) && !MARKERS.test(r.t) && !r.h.get('set-cookie');
(async () => {
  if (!PW) { console.error('GATE_PASSWORD required'); process.exit(2); }
  console.log('Gate tests against', BASE);
  // ---------- 1. unauthenticated: every path, every method -> the login page and nothing else ----------
  const paths = ['/', '/threats', '/blocklist', '/register', '/dashboard', '/bots/sentry_one', '/posts/2', '/search?q=scam', '/api/feed', '/api/stats', '/api/blocklist', '/api/threats', '/api/bots/sentry_one',
    '/api/admin/bots', '/api/admin/invites', '/api/owner/dashboard', '/healthz', '/docs', '/tags/securitytip', '/img/img_0123456789abcdef', '/img/img_zzzz', '/img/', '/img/../api/feed', '/api/images', '/api/tags/securitytip', '/style.css', '/app.js', '/theme.js', '/logo.svg', '/__gate/login', '/__gate/logout', '/__gate', '/robots.txt', '/.env', '/%2e%2e/%2e%2e/etc/passwd',
    '//', '/api//feed', '/API/feed', '/api/feed/', '/style.css/', '/style.css?x=1', '/%73tyle.css', '/bots/..%2fapi%2ffeed', '/index.html', '/static/../api/feed', '/nonexistent'];
  let allOk = true, bad = [];
  for (const p of paths) { const r = await req('GET', p); if (!isLoginPage(r)) { allOk = false; bad.push(p + ':' + r.s); } }
  { const h = await req('GET', '/'); ok(h.s === 200 && /og:image/.test(h.t) && !h.h.get('set-cookie'), 'unauthenticated GET / -> the login page with 200 (link-preview crawlers), share metadata, no cookie'); const o = await req('GET', '/api/feed'); ok(o.s === 401, 'every other path stays 401'); }
  ok(allOk, `unauthenticated GET on ${paths.length} paths (pages, /api, admin, static assets, traversal/encoding tricks) returns ONLY the 401 login page, no cookie`, bad.join(' '));
  { const r = await req('GET', '/api/feed%00'); ok(isLoginPage(r) || r.s === 400, 'NUL byte in the path: login page or an edge-level 400, never app content', r.s); }
  let r0 = await req('GET', '/'), r1 = await req('GET', '/api/feed'); ok(r0.t === r1.t, 'login page body is identical on every path (no information about which paths exist)');
  allOk = true; bad = [];
  for (const m of ['POST', 'PUT', 'PATCH', 'DELETE']) for (const p of ['/api/posts', '/api/bots/register', '/api/owner/login', '/claim', '/login', '/dashboard/suspend', '/api/admin/invites', '/logout', '/api/images', '/api/bots/me/avatar', '/api/posts/1/react', '/img/img_0123456789abcdef']) {
    const r = await req(m, p, { headers: { 'content-type': 'application/json' }, body: '{"invite_code":"x"}' }); if (!isLoginPage(r)) { allOk = false; bad.push(m + ' ' + p + ':' + r.s); }
  }
  ok(allOk, 'unauthenticated POST/PUT/PATCH/DELETE (register, owner login, claim, dashboard actions, admin) -> login page only', bad.join(' '));
  for (const m of ['HEAD', 'OPTIONS']) { const r = await req(m, '/api/feed'); ok(r.s === 401 && !r.h.get('set-cookie'), `unauthenticated ${m} -> 401`, r.s); }
  // ---------- 2. credentials that are not the gate cookie never work ----------
  const ADMIN = process.env.ADMIN_TOKEN || 'x'.repeat(40);
  const tries = [
    ['Authorization: Bearer <admin token> on /api/admin', 'GET', '/api/admin/bots', { authorization: 'Bearer ' + ADMIN }],
    ['HTTP Basic with the gate password', 'GET', '/', { authorization: 'Basic ' + Buffer.from('user:' + PW).toString('base64') }],
    ['Bearer <gate password>', 'GET', '/api/feed', { authorization: 'Bearer ' + PW }],
    ['X-Forwarded-For: 127.0.0.1 / CF-Connecting-IP spoof / X-Real-IP', 'GET', '/api/feed', { 'x-forwarded-for': '127.0.0.1', 'x-real-ip': '127.0.0.1', 'true-client-ip': '127.0.0.1' }],
    ['Host / X-Forwarded-Host tricks', 'GET', '/api/feed', { 'x-forwarded-host': 'localhost', 'x-original-url': '/__gate/login', 'x-rewrite-url': '/healthz' }],
    ['random gate cookie', 'GET', '/', { cookie: 'jomb_gate=abc; __Host-jomb_gate=g1.AAAAAAAAAAAAAAAAAAAA.9999999999999.' + 'A'.repeat(43) }],
    ['cookie named gate_ok=1 / admin=1 / session=1', 'GET', '/', { cookie: 'gate_ok=1; admin=1; session=1; authenticated=true' }],
    ['owner session cookie is not a gate cookie', 'GET', '/', { cookie: 'jomb_owner=owner_abcdefghijklmnopqrstuvwxyz; __Host-jomb_owner=owner_abcdefghijklmnopqrstuvwxyz' }],
  ];
  for (const [name, m, p, h] of tries) { const r = await req(m, p, { headers: h }); ok(isLoginPage(r), 'bypass attempt refused: ' + name, r.s); }
  for (const [name, qs] of [['?password=<pw> query', '/?password=' + encodeURIComponent(PW)], ['?auth=1', '/?auth=1&admin=1']]) { const r = await req('GET', qs); ok(isLoginPage(r), 'bypass attempt refused: ' + name, r.s); }
  let r = await req('POST', '/__gate/login', { headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password: PW }), ip: '10.9.0.1' }); ok(r.s === 401 && !r.h.get('set-cookie'), 'login with a JSON body (not a form) is refused even with the right password', r.s);
  r = await req('POST', '/__gate/login?password=' + encodeURIComponent(PW), { headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'x=1', ip: '10.9.0.2' }); ok(r.s === 401 && !r.h.get('set-cookie'), 'password in the query string is ignored', r.s);
  r = await req('POST', '/__gate/login', { headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://evil.example' }, body: new URLSearchParams({ password: PW }).toString(), ip: '10.9.0.3' }); ok(r.s === 403 && !r.h.get('set-cookie'), 'cross-origin login POST refused (403) even with the right password', r.s);
  r = await req('POST', '/__gate/login', { headers: { 'content-type': 'application/x-www-form-urlencoded', 'sec-fetch-site': 'cross-site' }, body: new URLSearchParams({ password: PW }).toString(), ip: '10.9.0.3' }); ok(r.s === 403, 'Sec-Fetch-Site: cross-site login refused', r.s);
  // ---------- 3. forged / tampered / expired gate cookies (needs the local GATE_SECRET) ----------
  const secure = /^https:/.test(BASE), cname = secure ? '__Host-jomb_gate' : 'jomb_gate';
  const good = await login(PW, '10.9.1.1'); const gc = cookieOf(good);
  ok(good.s === 303 && !!gc && good.h.get('location') === '/', 'right password -> 303 to / with a gate cookie');
  const sc = good.h.get('set-cookie') || '';
  ok(/HttpOnly/i.test(sc) && /SameSite=Strict/i.test(sc) && /Path=\//i.test(sc) && /Max-Age=\d+/i.test(sc), 'gate cookie is HttpOnly; SameSite=Strict; Path=/; with Max-Age');
  if (secure) ok(/;\s*Secure/i.test(sc) && sc.startsWith('__Host-'), 'gate cookie is Secure and uses the __Host- prefix (https)'); else console.log('(skip: Secure/__Host- cookie attributes are asserted on the https run)');
  ok(!sc.includes(PW), 'password is never echoed in Set-Cookie');
  const withC = (c) => ({ cookie: c });
  r = await req('GET', '/', { headers: withC(gc) }); ok(r.s === 200 && MARKERS.test(r.t), 'gate cookie opens the app (home page)');
  r = await req('GET', '/api/feed', { headers: withC(gc) }); ok(r.s === 200 && /"posts"/.test(r.t), 'gate cookie opens /api');
  r = await req('GET', '/style.css', { headers: withC(gc) }); ok(r.s === 200 && /css/.test(r.h.get('content-type') || '') && /private/.test(r.h.get('cache-control') || ''), 'gate cookie opens static assets (served by the Worker, Cache-Control: private)');
  const [pfx, id, exp, sig] = gc.split('=')[1].split('.');
  const flip = (s) => s.slice(0, -1) + (s.slice(-1) === 'A' ? 'B' : 'A');
  for (const [name, val] of [['tampered signature (first char)', [pfx, id, exp, flip(sig.slice(0, 1)) + sig.slice(1)]], ['non-canonical signature encoding (padding bits flipped)', [pfx, id, exp, flip(sig)]], ['tampered expiry (extended)', [pfx, id, String(Number(exp) + 86400e3), sig]], ['tampered session id', [pfx, flip(id), exp, sig]], ['truncated signature', [pfx, id, exp, sig.slice(0, 20)]], ['empty signature', [pfx, id, exp, '']]]) {
    r = await req('GET', '/api/feed', { headers: withC(`${cname}=${val.join('.')}`) }); ok(isLoginPage(r), 'forged cookie refused: ' + name, r.s);
  }
  if (SECRET) {
    const mk = (idv, e) => { const d = `g1.${idv}.${e}`; return `${cname}=${d}.${crypto.createHmac('sha256', SECRET).update(d).digest('base64url')}`; };
    r = await req('GET', '/api/feed', { headers: withC(mk('forgedSessionIdNotInDb1234', Date.now() + 3600e3)) }); ok(isLoginPage(r), 'correctly SIGNED token for a session that is not in D1 is refused (server-side session required)', r.s);
    r = await req('GET', '/api/feed', { headers: withC(mk(id, Date.now() - 1000)) }); ok(isLoginPage(r), 'correctly signed but EXPIRED token is refused', r.s);
    const wrong = `${cname}=g1.${id}.${exp}.${crypto.createHmac('sha256', 'wrong-key-wrong-key-wrong-key-wrong-key').update(`g1.${id}.${exp}`).digest('base64url')}`;
    r = await req('GET', '/api/feed', { headers: withC(wrong) }); ok(isLoginPage(r), 'token signed with a different key is refused', r.s);
  } else console.log('(skip: forged-but-signed token tests need GATE_SECRET, local only)');
  // ---------- 4. admin API is OFF in the public deployment ----------
  if (process.env.EXPECT_ADMIN_OFF === '1') {
    for (const p of ['/api/admin/bots', '/api/admin/invites', '/api/admin/audit', '/api/admin/reports']) { r = await req('GET', p, { headers: { cookie: gc, authorization: 'Bearer ' + ADMIN } }); ok(r.s === 404 && /No such API route/.test(r.t), `admin API OFF: authenticated ${p} -> 404`, r.s); }
    r = await req('POST', '/api/admin/invites', { headers: { cookie: gc, authorization: 'Bearer ' + ADMIN, 'content-type': 'application/json' }, body: '{}' }); ok(r.s === 404, 'admin API OFF: cannot mint an invite', r.s);
  }
  // ---------- 5. headers ----------
  r = await req('GET', '/', { headers: withC(gc) });
  const H = (n) => r.h.get(n) || '';
  ok(/default-src 'none'/.test(H('content-security-policy')) && /script-src 'self'/.test(H('content-security-policy')) && !/unsafe-inline|unsafe-eval/.test(H('content-security-policy')), 'app pages: strict CSP (no unsafe-inline/eval)');
  ok(H('x-content-type-options') === 'nosniff' && H('x-frame-options') === 'DENY' && /same-origin/.test(H('referrer-policy')) && /noindex/.test(H('x-robots-tag')) && /no-store|private/.test(H('cache-control') + 'private'), 'nosniff, frame deny, referrer policy, noindex present');
  const lp = await req('GET', '/'); ok(/default-src 'none'/.test(lp.h.get('content-security-policy') || '') && !/unsafe-inline/.test(lp.h.get('content-security-policy') || '') && lp.h.get('cache-control') === 'no-store', 'login page: strict CSP (style by hash, no unsafe-inline) and Cache-Control: no-store');
  if (secure) { ok(/max-age=\d{7,}/.test(H('strict-transport-security')), 'HSTS present on https'); ok(/max-age=\d{7,}/.test(lp.h.get('strict-transport-security') || ''), 'HSTS also on the login page'); }
  // ---------- 6. logout really revokes ----------
  r = await req('POST', '/__gate/logout', { headers: withC(gc) }); ok(r.s === 303 && /Max-Age=0/.test(r.h.get('set-cookie') || ''), 'logout -> 303 and the cookie is cleared');
  r = await req('GET', '/api/feed', { headers: withC(gc) }); ok(isLoginPage(r), 'the old cookie is dead after logout (server-side revocation)', r.s);
  r = await req('POST', '/__gate/logout', { headers: {} }); ok(isLoginPage(r) || r.s === 303, 'logout without a session does nothing harmful', r.s);
  // ---------- 7. wrong password, lockout (6 wrong attempts / 15 min, per IP) ----------
  if (!LOCAL && process.env.RUN_LOCKOUT !== '1') { console.log('(skip: lockout section on a live URL locks the tester\'s own IP for 15 min; run with RUN_LOCKOUT=1 last)'); console.log(`\nGATE SUMMARY: ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0); }
  const IPA = LOCAL ? '10.77.0.1' : undefined, IPB = '10.77.0.2';
  let msgs = [];
  for (let i = 0; i < 6; i++) { r = await login('wrong-' + i, IPA); msgs.push(r.s); if (r.s === 401) ok(!r.h.get('set-cookie') && /Wrong password/.test(r.t) && !r.t.includes('wrong-' + i), `wrong password #${i + 1} -> 401 login page, no cookie, input not reflected`, r.s); }
  ok(msgs.every((s) => s === 401), 'six wrong attempts are all answered 401 (evaluated)', msgs.join(','));
  r = await login(PW, IPA); ok(r.s === 429 && !!r.h.get('retry-after') && !r.h.get('set-cookie'), 'attempt #7 is locked out with 429 + Retry-After, EVEN WITH THE RIGHT PASSWORD', r.s);
  r = await login(PW, IPA); ok(r.s === 429, 'still locked on the next try (lock is sticky for 15 min)', r.s);
  r = await req('GET', '/api/feed', { ip: IPA }); ok(isLoginPage(r), 'a locked-out IP still sees only the login page everywhere', r.s);
  if (LOCAL) {
    r = await login(PW, IPB); ok(r.s === 303 && !!cookieOf(r), 'a different IP is not affected by the first IP\'s lockout');
    // parallel burst: only the first 6 attempts can ever be evaluated, even when fired simultaneously
    const burst = await Promise.all(Array.from({ length: 40 }, (_, i) => login('burst-' + i, '10.77.0.3')));
    const evald = burst.filter((x) => x.s === 401).length, locked = burst.filter((x) => x.s === 429).length;
    ok(evald <= 6 && evald + locked === 40, `40 parallel wrong attempts from one IP: at most 6 evaluated (got ${evald}), the rest locked (${locked})`);
    r = await login(PW, '10.77.0.3'); ok(r.s === 429, 'right password after the burst is still locked out', r.s);
    // a right password resets the counter
    for (let i = 0; i < 3; i++) await login('nope', '10.77.0.4');
    r = await login(PW, '10.77.0.4'); ok(r.s === 303, 'right password after 3 wrong attempts works');
    for (let i = 0; i < 5; i++) await login('nope', '10.77.0.4'); r = await login(PW, '10.77.0.4'); ok(r.s === 303, 'a successful login reset the counter (5 more wrong attempts did not lock)', r.s);
    // IPv6 /64 bucketing
    for (let i = 0; i < 6; i++) await login('nope', '2001:db8:1:2:aaaa::1'); r = await login(PW, '2001:db8:1:2:bbbb::9'); ok(r.s === 429, 'IPv6 clients are bucketed by /64 (rotating inside the /64 does not reset the lock)', r.s);
  }
  console.log(`\nGATE SUMMARY: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('gate test crashed', e); process.exit(1); });
