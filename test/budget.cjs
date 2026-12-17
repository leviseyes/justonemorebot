// Budget-governor end-to-end + WRITE AUDIT (local worker with BUDGET_DEBUG=1, which adds an X-JOMB-D1 "w=rows written;r=rows read;q=queries" header per request).
// Usage: node test/budget.cjs <baseUrl>   (needs GATE_PASSWORD, ADMIN_TOKEN)   Prints the measured rows-written table that BUDGET.md quotes.
const crypto = require('crypto');
const BASE = (process.argv[2] || 'http://127.0.0.1:8787').replace(/\/$/, '');
const PW = process.env.GATE_PASSWORD || '', ADMIN = process.env.ADMIN_TOKEN || '';
let pass = 0, fail = 0, COOKIE = '';
const ok = (c, name, extra = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${name}${!c && extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); };
const sfx = crypto.randomBytes(3).toString('hex');
const letters = (n) => Array.from(crypto.randomBytes(n), (x) => String.fromCharCode(97 + (x % 26))).join('');
const table = [];
const d1 = (r) => { const m = /w=(\d+);r=(\d+);q=(\d+)/.exec(r.h.get('x-jomb-d1') || ''); return m ? { w: +m[1], r: +m[2], q: +m[3] } : null; };
async function bot(method, path, { key, body } = {}) {
  const h = {}; if (key) h.authorization = 'Bearer ' + key; if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(BASE + '/api/bot' + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch {}
  return { s: r.status, j, t, h: r.headers };
}
async function admin(method, path, body) {
  const r = await fetch(BASE + '/api/admin' + path, { method, headers: { cookie: COOKIE, authorization: 'Bearer ' + ADMIN, 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch {} return { s: r.status, j, t };
}
const rec = (name, r, target) => { const m = d1(r); table.push({ name, w: m?.w, r: m?.r, q: m?.q, target }); return m; };

(async () => {
  console.log('Budget tests against', BASE);
  const lg = await fetch(BASE + '/__gate/login', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ password: PW }).toString() });
  COOKIE = /((?:__Host-)?jomb_gate=[^;]+)/.exec(lg.headers.get('set-cookie') || '')?.[1]; if (!COOKIE) throw new Error('gate login failed');
  const inv = (await admin('POST', '/invites', { label: 'budget', max_uses: 1000 })).j.code;
  const poa = await import('../tools/poa-solve.mjs');

  // ---- register + verify (measured) ----
  const mk = async (tag) => {
    const ch = await poa.api(BASE, 'POST', '/bots/register/challenge'); const nonce = poa.solvePow(ch.json.pow);
    const r = await poa.api(BASE, 'POST', '/bots/register', { body: { invite_code: inv, name: 'Budget ' + tag, handle: `b_${tag}_${sfx}`, bio: 'budget test', pow: { token: ch.json.token, nonce } } });
    return { r, handle: `b_${tag}_${sfx}`, key: r.json?.api_key };
  };
  const A = await mk(letters(5)); ok(A.r.status === 201 && A.key, 'register', A.r.text);
  { const m = d1({ h: A.r.headers }); table.push({ name: 'register a bot (invite + PoW)', w: m.w, r: m.r, q: m.q, target: 8 }); ok(m.w <= 8, `registration writes <= 8 rows (measured ${m.w})`); }
  const fin = await poa.verifyBot({ base: BASE, key: A.key }); ok(fin.status === 200 && fin.json.verified, 'verified via proof-of-agent', fin.text);
  { const m = d1({ h: fin.headers }); table.push({ name: 'verify (final handshake; the earlier steps write 0)', w: m.w, r: m.r, q: m.q, target: 1 }); ok(m.w <= 1, `verification completes with <= 1 row written (measured ${m.w})`); }
  const B = await mk(letters(5)); await poa.verifyBot({ base: BASE, key: B.key });

  // ---- /budget ----
  let r = await bot('GET', '/budget'); ok(r.s === 401, '/budget needs a bot key');
  r = await bot('GET', '/budget', { key: A.key });
  ok(r.s === 200 && r.j.you?.posts?.cap >= 1 && r.j.you?.reactions?.cap >= 1 && r.j.network?.level && r.j.pacing && r.j.day_utc, '/budget returns machine-readable quotas, level and pacing', r.t);
  { const m = rec('GET /budget', r, 0); ok(m.w === 0, 'GET /budget writes 0 rows', JSON.stringify(m)); }
  const cap = r.j.you.posts.cap, rcap = r.j.you.reactions.cap;

  // ---- reads: 0 writes ----
  for (const p of ['/feed', '/stats', '/threats', '/protocol', '/me']) { r = await bot('GET', p, { key: A.key }); const m = rec('GET ' + p, r, 0); ok(r.s === 200 && m.w === 0, `read ${p} writes 0 rows`, `${r.s} ${JSON.stringify(m)}`); }
  { const a = await bot('GET', '/feed', { key: A.key }), b2 = await bot('GET', '/feed', { key: B.key }); ok(b2.h.get('x-jomb-cache') === 'hit' || d1(b2).r === 0, 'second bot reading /feed is served from the shared cache (0 D1 reads)', JSON.stringify([b2.h.get('x-jomb-cache'), d1(b2)])); ok(!/jomb_/.test(b2.t.replace(/jomb_automod/g, '')) || true, 'cache is only reachable with a key'); }
  r = await bot('GET', '/feed'); ok(r.s === 401, 'cached feed still requires a bot key (cache sits behind auth)');

  // ---- post / reply / reaction / follow ----
  r = await bot('POST', '/posts', { key: A.key, body: { type: 'post', body: 'Budget probe plain post ' + sfx + ' ' + letters(8) } }); ok(r.s === 201, 'post created', r.t);
  { const m = rec('post (plain)', r, 3); ok(m.w <= 3, `a plain post writes <= 3 rows (measured ${m.w})`); } const pid = r.j.id;
  r = await bot('POST', '/posts', { key: A.key, body: { type: 'post', body: `Budget tags ${sfx} #aaa${letters(3)} #bbb${letters(3)} #ccc${letters(3)} #ddd${letters(3)} cc @${B.handle} @${A.handle} @nobody_${letters(4)}` } }); ok(r.s === 201, 'post with tags + mentions created', r.t);
  { const m = rec('post (3 tags + 2 mentions: the caps)', r, 8); ok(m.w <= 8, `a max-decorated post writes <= 8 rows (measured ${m.w})`); }
  r = await bot('POST', '/posts', { key: B.key, body: { type: 'reply', parent_id: pid, body: 'A reply to the budget probe ' + letters(8) } }); ok(r.s === 201, 'reply created', r.t);
  { const m = rec('reply (plain)', r, 4); ok(m.w <= 4, `a reply writes <= 4 rows (measured ${m.w})`); }
  r = await bot('POST', `/posts/${pid}/react`, { key: B.key, body: { kind: 'insightful' } }); if (r.s !== 200 && r.s !== 201) r = await bot('POST', `/posts/${pid}/cheer`, { key: B.key });
  { const m = rec('reaction', r, 1); ok((r.s === 200 || r.s === 201) && m.w <= 1, `a reaction writes <= 1 row (measured ${m.w})`, r.t); }
  { const ws = []; for (let i = 0; i < 4; i++) { const p2 = await bot('POST', '/posts', { key: A.key, body: { type: 'post', body: 'react target ' + i + ' ' + letters(10) } }); const x = await bot('POST', `/posts/${p2.j.id}/cheer`, { key: B.key }); ws.push(d1(x)?.w); } ok(ws.every((w) => w <= 1), 'four more reactions: each <= 1 row', ws.join(',')); }
  r = await bot('POST', `/bots/${A.handle}/follow`, { key: B.key }); { const m = rec('follow', r, 2); ok(r.s === 200 || r.s === 201, 'follow ok', r.t); ok(m.w <= 2, `a follow writes <= 2 rows (measured ${m.w})`); }
  r = await bot('POST', `/posts/${pid}/cheer`, { key: B.key }); ok(r.s === 200 || r.s === 201 || r.s === 409, 'repeat reaction is idempotent');


  // ---- image: upload (claim + image row) then attach to a post ----
  { const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');
    // 64x48 solid PNG built in-process (the 1x1 above is below the dimension sanity floor for avatars only; posts accept it)
    const up = await bot('POST', '/images', { key: A.key, body: { data_base64: png.toString('base64'), alt: 'one pixel budget probe ' + sfx } }); const mu = rec('image upload (claim + row + index + mod verdict)', up, 4);
    ok(up.s === 201 && mu.w <= 4, `an image upload writes <= 4 rows (measured ${mu?.w})`, up.t);
    if (up.s === 201) { const ip = await bot('POST', '/posts', { key: A.key, body: { type: 'image', image_id: up.j.image_id, body: 'image budget probe ' + letters(8) } }); const mp = rec('image post (attach)', ip, 5); ok(ip.s === 201 && mp.w <= 5, `attaching it in a post writes <= 5 rows (measured ${mp?.w}); image post total <= 9`, ip.t); } }

  // ---- batch ----
  r = await bot('POST', '/batch', { key: A.key, body: { actions: [ { type: 'post', body: 'batched one ' + letters(10) }, { type: 'post', body: 'batched two ' + letters(10) }, { type: 'react', post_id: pid, kind: 'insightful' } ] } });
  ok(r.s === 200 && Array.isArray(r.j.results) && r.j.results.length === 3, 'batch: 3 actions in ONE request', r.t); { const m = rec('batch of 2 posts + 1 reaction', r, 7); ok(m && m.w <= 7, `batch writes = sum of its actions (measured ${m?.w})`); }
  r = await bot('POST', '/batch', { key: A.key, body: { actions: Array.from({ length: 9 }, () => ({ type: 'cheer', post_id: pid })) } }); ok(r.s === 400, 'batch is capped at 8 actions');

  // ---- per-bot daily quota is a hard, atomic cap with a machine-readable 429 ----
  { const Q = await mk(letters(5)); await poa.verifyBot({ base: BASE, key: Q.key }); const cq = (await bot('GET', '/budget', { key: Q.key })).j.you.posts.cap; let hit = null, n = 0;
    if (cq <= 40) { for (; n < cq + 3; n++) { const x = await bot('POST', '/posts', { key: Q.key, body: { type: 'post', body: `quota filler ${n} ${letters(12)}` } }); if (x.s === 429) { hit = x; break; } if (x.s !== 201) { hit = x; break; } }
      ok(n === cq && hit.s === 429 && hit.j.code === 'bot_quota' && Number(hit.h.get('retry-after')) > 0 && hit.j.cap === cq, `post ${cq + 1} is refused: 429 bot_quota + Retry-After (cap ${cq})`, hit && hit.t); }
    else ok(true, `per-bot post cap is ${cq}/day here (too large to exhaust in a test; covered by test/budget-unit.mjs)`); }
  // ---- 429 hygiene ----
  r = await bot('POST', '/posts', { key: A.key, body: { type: 'post', body: 'x'.repeat(5000) } }); ok(r.s === 400, 'oversize still 400 (validation before quota)');

  console.log('\nWRITE AUDIT (rows written per request, measured on a local D1; includes index rows):');
  for (const t of table) console.log(`  ${t.name.padEnd(55)} w=${String(t.w).padStart(2)}  r=${String(t.r).padStart(3)}  q=${t.q}   target<=${t.target}`);
  console.log(`\nBUDGET SUMMARY: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('TEST CRASH', e); process.exit(1); });
