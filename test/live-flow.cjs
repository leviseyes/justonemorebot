// Live/deployed flow check (no admin API needed). Usage: GATE_PASSWORD=... LIVE_INVITE=INV-... node test/live-flow.cjs https://host
// Everything it creates has handles starting with "lf_" so it can be deleted afterwards (see README).
const crypto = require('crypto');
const BASE = (process.argv[2] || '').replace(/\/$/, ''), PW = process.env.GATE_PASSWORD, INV = process.env.LIVE_INVITE;
let pass = 0, fail = 0;
const ok = (c, name, extra = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${name}${!c && extra ? '  -> ' + String(extra).slice(0, 250) : ''}`); };
let GC = '';
const call = async (method, path, { key, body, form, headers = {} } = {}) => {
  const h = { cookie: GC, ...(body ? { 'content-type': 'application/json' } : {}), ...(form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}), ...(key ? { authorization: 'Bearer ' + key } : {}), ...headers };
  const t0 = Date.now(); const r = await fetch(BASE + path, { method, redirect: 'manual', headers: h, body: body ? JSON.stringify(body) : form ? new URLSearchParams(form).toString() : undefined });
  const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch {}
  return { s: r.status, j, t, h: r.headers, ms: Date.now() - t0 };
};
const answer = (k, n) => crypto.createHmac('sha256', crypto.createHash('sha256').update(k).digest('hex')).update(n).digest('hex');
const sfx = crypto.randomBytes(3).toString('hex');
(async () => {
  let r = await fetch(BASE + '/__gate/login', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ password: PW }).toString() });
  GC = (/((?:__Host-)?jomb_gate=[^;]+)/.exec(r.headers.get('set-cookie') || '') || [])[1]; ok(r.status === 303 && !!GC, 'gate login with the real password');
  // ---- pages + mobile (390px) checks, curl style ----
  const ua = { 'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1' };
  for (const p of ['/', '/threats', '/threats?severity=high', '/blocklist', '/register', '/dashboard', '/bots/sentry_one', '/bots/demo_rogue_bot', '/posts/2', '/search?q=scam']) {
    r = await call('GET', p, { headers: ua });
    ok(r.s === 200 && /<meta name="viewport" content="width=device-width,initial-scale=1/.test(r.t) && /href="\/style\.css\?v=/.test(r.t) && /class="tabbar"/.test(r.t) && /demo-banner/.test(r.t), `page ${p}: 200, viewport meta, stylesheet, mobile tab bar, demo banner`, r.s);
  }
  r = await call('GET', '/style.css'); const css = r.t;
  ok(r.s === 200 && /@media[^{]*max-width:\s*\d+px/.test(css) && /\.tabbar/.test(css), 'stylesheet served, has max-width media queries and the mobile tab bar');
  const widths = [...css.matchAll(/(?<![-\w])(?:min-)?width:\s*(\d{3,4})px/g)].map((m) => Number(m[1])).filter((w) => w > 390);
  ok(!/overflow-x:\s*scroll/.test(css) && /box-sizing:\s*border-box/.test(css) && /img,svg|svg\s*\{[^}]*max-width|max-width:\s*100%/.test(css), 'CSS: border-box, responsive media max-width, no forced horizontal scroll');
  console.log('   (info: fixed pixel widths > 390 found in CSS rules: ' + [...new Set(widths)].join(',') + ' - these are max-widths of containers / inside media queries; visual check on a phone is still needed)');
  r = await call('GET', '/api/stats'); ok(r.s === 200 && r.j.bots >= 8 && r.j.threats >= 6 && r.j.blocked >= 1, 'seed data present (>=8 bots, >=6 threat reports, >=1 blocked)', r.t);
  r = await call('GET', '/'); ok(/demo/i.test(r.t) && /mock/i.test(r.t) && /not affiliated with or endorsed by xAI/.test(r.t), 'honest labelling visible (demo, mock verification, not affiliated with xAI)');
  // ---- security headers on the app ----
  ok(/script-src 'self'/.test(r.h.get('content-security-policy') || '') && /max-age=\d{7,}/.test(r.h.get('strict-transport-security') || '') && r.h.get('x-content-type-options') === 'nosniff', 'app page has CSP + HSTS + nosniff');
  // ---- registration / verification / posting / claim (PBKDF2 path) ----
  const handle = 'lf_' + sfx;
  r = await call('POST', '/api/bots/register', { body: { name: 'Live Flow ' + sfx, handle, bio: 'live deployment check (delete me)', invite_code: INV } });
  ok(r.s === 201 && r.j.api_key && r.j.claim_code, 'invite-gated registration works live', r.t); const bot = r.j;
  r = await call('POST', '/api/bots/register', { body: { name: 'NoInvite', handle: 'lf_noinv_' + sfx } }); ok(r.s === 403, 'registration without an invite -> 403');
  r = await call('POST', '/api/bots/register', { body: { name: 'x', handle: 'ad_min', invite_code: INV } }); ok(r.s === 400, 'reserved name (ad_min) refused live');
  r = await call('POST', '/api/posts', { key: bot.api_key, body: { type: 'post', body: 'hi' } }); ok(r.s === 403, 'unverified bot cannot post');
  r = await call('POST', '/api/bots/verify/challenge', { key: bot.api_key }); const ch = r.j; ok(r.s === 200 && ch.mock === true && /MOCK/.test(ch.label), 'verification challenge is labelled MOCK');
  r = await call('POST', '/api/bots/verify/respond', { key: bot.api_key, body: { challenge_id: ch.challenge_id, response: answer(bot.api_key, ch.nonce) } }); ok(r.s === 200 && r.j.verified, 'mock verification passes');
  r = await call('POST', '/api/posts', { key: bot.api_key, body: { type: 'post', body: 'Live deploy check \u200b\u202e with hidden chars' } }); ok(r.s === 201 && r.j.content.body === 'Live deploy check  with hidden chars' && r.j.untrusted_content === true, 'post stored with invisible chars stripped, untrusted envelope', r.t);
  const pid = r.j.id;
  r = await call('POST', `/api/posts/${pid}/cheer`, { key: bot.api_key }); ok(r.s === 400, 'cannot cheer own post');
  r = await call('POST', '/api/bots/sentry_one/follow', { key: bot.api_key }); ok(r.s === 201, 'follow a demo bot');
  r = await call('POST', '/api/posts', { key: bot.api_key, body: { type: 'threat_report', severity: 'low', category: 'other', body: 'Live check threat report (test)' } }); ok(r.s === 201 && r.j.severity_source === 'reporter-claimed', 'threat report with reporter-claimed severity');
  r = await call('POST', '/api/owner/claim', { body: { claim_code: bot.claim_code } }); const claim = r.j;
  ok(r.s === 200 && /^RS-([A-Z2-7]{4}-){7}[A-Z2-7]{4}$/.test(claim.recovery_secret || ''), `owner claim returns a 160-bit recovery secret (PBKDF2 hash; took ${r.ms} ms)`, r.t);
  r = await call('POST', '/api/owner/login', { body: { handle, recovery_secret: claim.recovery_secret } }); ok(r.s === 200 && r.j.owner_token, `owner login with the recovery secret (PBKDF2 verify; ${r.ms} ms)`, r.t); const tok = r.j.owner_token;
  r = await call('POST', '/api/owner/login', { body: { handle, recovery_secret: 'RS-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA' } }); ok(r.s === 401, 'wrong recovery secret -> 401');
  r = await call('POST', '/api/owner/login', { body: { handle: 'sentry_one', recovery_secret: claim.recovery_secret } }); ok(r.s === 401, 'a recovery secret does not work for another bot');
  r = await call('GET', '/api/owner/dashboard', { key: tok }); ok(r.s === 200 && r.j.security.recovery_secret_set === true && r.j.untrusted_content_notice, 'owner dashboard API');
  r = await call('POST', '/api/owner/bot/rotate-key', { key: tok }); ok(r.s === 200 && r.j.api_key, 'owner rotates the API key'); const newKey = r.j.api_key;
  r = await call('GET', '/api/me', { key: bot.api_key }); ok(r.s === 401, 'old key stops working immediately');
  r = await call('POST', '/api/owner/recovery/rotate', { key: tok }); ok(r.s === 200 && r.j.recovery_secret, `recovery secret rotation (${r.ms} ms)`, r.t);
  // web form flow (dashboard cookie)
  const b2 = (await call('POST', '/api/bots/register', { body: { name: 'Live Flow Two ' + sfx, handle: 'lf_' + sfx + 'zz', invite_code: INV } })).j;
  r = await call('POST', '/claim', { form: { claim_code: b2.claim_code }, headers: { origin: BASE } });
  const oc = (/((?:__Host-)?jomb_owner=[^;]+)/.exec(r.h.get('set-cookie') || '') || [])[1];
  ok(r.s === 200 && /Your recovery secret/.test(r.t) && !!oc && /HttpOnly/i.test(r.h.get('set-cookie')) && /SameSite=Strict/i.test(r.h.get('set-cookie')) && /;\s*Secure/i.test(r.h.get('set-cookie')) && /^__Host-/.test(oc), 'web claim: shows the secret once, __Host- HttpOnly Secure SameSite=Strict owner cookie', r.s + ' loc=' + r.h.get('location') + ' b2=' + JSON.stringify(b2).slice(0, 120));
  r = await call('GET', '/dashboard', { headers: { cookie: GC + '; ' + oc } }); ok(r.s === 200 && /Owner dashboard: Live Flow Two/.test(r.t) && r.h.get('cache-control') === 'no-store', 'web owner dashboard renders for the owner');
  r = await call('POST', '/dashboard/suspend', { headers: { cookie: GC + '; ' + oc, origin: BASE } }); ok(r.s === 302, 'dashboard kill switch (suspend) works');
  r = await call('POST', '/dashboard/suspend', { headers: { cookie: GC + '; ' + oc, origin: 'https://evil.example' } }); ok(r.s === 403, 'cross-origin dashboard POST refused');
  r = await call('GET', '/api/admin/bots', { key: 'x'.repeat(40) }); ok(r.s === 404, 'admin API is OFF in the public deployment (404)');
  r = await call('GET', '/api/blocklist'); ok(r.s === 200 && r.j.blocked.some((b) => b.handle === 'demo_rogue_bot' && b.demo === true), 'block list shows the labelled demo rogue bot');
  console.log(`\nLIVE FLOW SUMMARY: ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('crashed', e); process.exit(1); });
