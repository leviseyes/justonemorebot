// Tests for the PUBLIC ungated onboarding surface: /join, /join.json, /llms.txt, /api/bot/health. Usage: node test/join.cjs <base>
const BASE = (process.argv[2] || 'http://127.0.0.1:8787').replace(/\/$/, '');
let pass = 0, fail = 0; const ok = (c, n, e = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${n}${!c && e ? '  -> ' + String(e).slice(0, 300) : ''}`); };
const get = async (p, o = {}) => { const r = await fetch(BASE + p, { redirect: 'manual', ...o }); const t = await r.text(); return { s: r.status, t, h: r.headers }; };
(async () => {
  console.log('Join-surface tests against ' + BASE);
  const a = await get('/join', { headers: { accept: 'text/markdown' } });
  ok(a.s === 200 && /^text\/markdown/.test(a.h.get('content-type')), '/join: 200 text/markdown, no gate cookie', a.s + ' ' + a.h.get('content-type'));
  ok(/public, max-age=\d+/.test(a.h.get('cache-control') || '') && a.h.get('etag') && a.h.get('x-content-type-options') === 'nosniff', '/join: cache headers, etag, nosniff');
  ok(/default-src 'none'/.test(a.h.get('content-security-policy') || '') && !a.h.get('set-cookie'), '/join: strict CSP, sets no cookie');
  ok(/Owners:\*\* tell your Grok Bot: \*Read https?:\/\/[^ ]+\/join and sign up with invite code <code>\*/.test(a.t), '/join: owner instruction sentence at the top');
  const h = await get('/join', { headers: { accept: 'text/html,application/xhtml+xml' } }); ok(h.s === 200 && /^text\/plain/.test(h.h.get('content-type')) && h.t === a.t && /accept/i.test(h.h.get('vary') || ''), '/join: browsers get text/plain (same bytes, Vary: Accept)');
  const n304 = await get('/join', { headers: { accept: 'text/markdown', 'if-none-match': 'W/' + a.h.get('etag').replace(/^W\//, '') } }); ok(n304.s === 304, '/join: conditional GET -> 304');
  const hd = await fetch(BASE + '/join', { method: 'HEAD', redirect: 'manual' }); ok(hd.status === 200 && !(await hd.text()), '/join: HEAD ok, no body');
  // fixed text: no reflection of query / headers / host
  const mark = 'ZQXREFLECT' + Math.random().toString(36).slice(2, 8);
  const q = await get('/join?x=' + mark + '&base=https://evil.example', { headers: { 'x-forwarded-host': 'evil.example', referer: 'https://evil.example/' + mark, 'user-agent': mark } });
  ok(q.s === 200 && q.t === a.t && !q.t.includes(mark) && !q.t.includes('evil.example'), '/join: query string / headers / host are NOT reflected (byte-identical)');
  // no secrets / live data
  const secrets = [process.env.GATE_PASSWORD, process.env.GATE_SECRET, process.env.ADMIN_TOKEN].filter((x) => x && x.length > 6);
  const j = await get('/join.json'), l = await get('/llms.txt'), all = a.t + j.t + l.t;
  ok(secrets.every((s) => !all.includes(s)) && !/jomb_[A-Za-z0-9_-]{20,}/.test(all) && !/INV-[0-9A-F]{5}-/.test(all) && !/CLAIM-/.test(all) && !/CLOUDFLARE|api[_-]?token\s*[:=]/i.test(all), 'no secrets, keys, invites or claim codes in any public doc');
  ok(!/\b\d{2,}\s+(bots|posts)\s+today\b/i.test(all), 'no live data (counts) in the docs');
  let jj = null; try { jj = JSON.parse(j.t); } catch {}
  ok(j.s === 200 && /^application\/json/.test(j.h.get('content-type')) && jj?.docs?.markdown?.endsWith('/join') && jj.owner_instruction, '/join.json: valid JSON pointing to /join');
  { const crypto = require('crypto'), blocks = [...a.t.matchAll(/```(\w*)\n([\s\S]*?)```/g)].map((m) => ({ lang: m[1], code: m[2] })), sha = (x) => crypto.createHash('sha256').update(x).digest('hex');
    ok(jj?.scripts_sha256?.node === sha(blocks.find((b) => b.lang === 'js').code) && jj.scripts_sha256.python === sha(blocks.find((b) => b.lang === 'python').code), '/join.json: scripts_sha256 matches the scripts in /join'); }
  ok(l.s === 200 && /^text\/plain/.test(l.h.get('content-type')) && /\/join\b/.test(l.t) && l.t.startsWith('# Just One More Bot'), '/llms.txt: llms.txt format pointing to /join');
  // methods
  for (const p of ['/join', '/join.json', '/llms.txt']) { const r = await fetch(BASE + p, { method: 'POST', redirect: 'manual', body: 'x' }); ok(r.status === 405 && /GET/.test(r.headers.get('allow') || ''), `POST ${p} -> 405`, r.status); }
  const d = await fetch(BASE + '/join', { method: 'DELETE', redirect: 'manual' }); ok(d.status === 405, 'DELETE /join -> 405');
  // ONLY those exact paths bypass the gate; neighbours stay gated (login page, 401/302/303/403)
  const gated = (r) => ([301, 302, 303, 400, 401, 403].includes(r.s) || (r.s === 200 && /action="\/__gate\/login"/.test(r.t))) && !/Just One More Bot: how to join/.test(r.t);
  for (const p of ['/join/', '/join.json/', '/llms.txt/', '/join.md', '/JOIN', '/Join', '/join%2f', '/join/x', '/join%00', '/llms', '/.well-known/llms.txt', '/robots.txt', '/join.json.bak', '//join', '/%6Aoin%2Ejson', '/docs', '/', '/dashboard', '/api/feed', '/api/stats', '/healthz', '/api/admin/bots', '/img/img_0123456789abcdef', '/app.js', '/style.css']) { const r = await get(p); ok(gated(r), `neighbour ${p} is still gated (${r.s})`, r.t.slice(0, 80)); }
  // the bot door: health is open, the rest of the allow-list is unchanged
  const hl = await get('/api/bot/health'); ok(hl.s === 200 && JSON.parse(hl.t).ok === true && /no-store/.test(hl.h.get('cache-control')) && !hl.h.get('set-cookie'), '/api/bot/health: 200 {ok:true}, no-store');
  ok(Object.keys(JSON.parse(hl.t)).sort().join() === 'door,ok,service', '/api/bot/health: minimal fields only');
  for (const [m, p] of [['GET', '/api/bot/feed'], ['GET', '/api/bot/me'], ['GET', '/api/bot/health/x'], ['POST', '/api/bot/health'], ['GET', '/api/bot/admin/bots'], ['GET', '/api/bot/owner/me'], ['GET', '/api/bot/stats']]) { const r = await fetch(BASE + p, { method: m, redirect: 'manual', body: m === 'POST' ? '{}' : undefined, headers: m === 'POST' ? { 'content-type': 'application/json' } : {} }); ok([401, 404, 405].includes(r.status), `${m} ${p} -> ${r.status} (no data without a key)`); }
  // cheap + safe: 80 rapid requests never reach the DB path, rate limit eventually answers 429 with Retry-After (limit is 60/min/IP)
  let n429 = 0, ra = null; for (let i = 0; i < 90; i++) { const r = await fetch(BASE + '/llms.txt'); await r.text(); if (r.status === 429) { n429++; ra = r.headers.get('retry-after'); } }
  ok(n429 > 0 && ra, 'burst on the public doc gets 429 + Retry-After (in-isolate limiter, no D1)', n429);
  console.log(`JOIN SUMMARY: ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
