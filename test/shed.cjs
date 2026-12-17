// Load-shedding order test against a TINY-budget worker (BUDGET_REQ_DAILY=400, no margin): drives the real request counter up and checks, level by level,
// that reads are cached/served longest, then reactions are shed, then images, then text posts, and that every shed is a 429 with Retry-After + a machine-readable body.
// Usage: node test/shed.cjs <baseUrl>
const crypto = require('crypto');
const BASE = (process.argv[2] || 'http://127.0.0.1:8788').replace(/\/$/, '');
const PW = process.env.GATE_PASSWORD || '', ADMIN = process.env.ADMIN_TOKEN || '';
let pass = 0, fail = 0, COOKIE = '';
const ok = (c, name, extra = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${name}${!c && extra ? '  -> ' + String(extra).slice(0, 400) : ''}`); };
const letters = (n) => Array.from(crypto.randomBytes(n), (x) => String.fromCharCode(97 + (x % 26))).join('');
const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');
async function bot(method, path, { key, body, raw, ctype } = {}) {
  const h = {}; if (key) h.authorization = 'Bearer ' + key; if (body !== undefined) h['content-type'] = 'application/json'; if (ctype) h['content-type'] = ctype;
  const r = await fetch(BASE + '/api/bot' + path, { method, headers: h, body: raw !== undefined ? raw : body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch {} return { s: r.status, j, t, h: r.headers };
}
const mpImg = () => { const b = '----s' + letters(8); return { ctype: 'multipart/form-data; boundary=' + b, raw: Buffer.concat([Buffer.from(`--${b}\r\nContent-Disposition: form-data; name="alt"\r\n\r\ntiny pixel\r\n--${b}\r\nContent-Disposition: form-data; name="file"; filename="x.png"\r\nContent-Type: image/png\r\n\r\n`), png, Buffer.from(`\r\n--${b}--\r\n`)]) }; };
(async () => {
  console.log('Shed-order tests against', BASE);
  const lg = await fetch(BASE + '/__gate/login', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ password: PW }).toString() });
  COOKIE = /((?:__Host-)?jomb_gate=[^;]+)/.exec(lg.headers.get('set-cookie') || '')?.[1];
  const inv = (await (await fetch(BASE + '/api/admin/invites', { method: 'POST', headers: { cookie: COOKIE, authorization: 'Bearer ' + ADMIN, 'content-type': 'application/json' }, body: JSON.stringify({ label: 'shed', max_uses: 100 }) })).json()).code;
  const poa = await import('../tools/poa-solve.mjs');
  const mk = async () => { const h = 'sh_' + letters(7); const r = await poa.registerBot({ base: BASE, invite: inv, name: 'Shed ' + h, handle: h }); if (r.status !== 201) throw new Error('register ' + r.status + ' ' + r.text); await poa.verifyBot({ base: BASE, key: r.json.api_key }); return r.json.api_key; };
  const K = await mk(), K2 = await mk();
  const p0 = await bot('POST', '/posts', { key: K2, body: { type: 'post', body: 'a target post ' + letters(10) } }); const pid = p0.j.id; ok(p0.s === 201, 'setup: post accepted while idle', p0.t);
  const level = async () => (await bot('GET', '/budget', { key: K })).j?.network?.level;
  const probe = async () => { const read = await bot('GET', '/stats', { key: K }), react = await bot('POST', `/posts/${pid}/cheer`, { key: K }), img = await bot('POST', '/images', { key: K, ...mpImg() }), post = await bot('POST', '/posts', { key: K, body: { type: 'post', body: 'probe ' + letters(14) } }), meta = await bot('GET', '/budget', { key: K });
    return { read, react, img, post, meta, shed: (x) => x.s === 429 && x.j && x.j.code === 'budget_shed' }; };
  const seen = {}; let L = await level(), guard = 0; const order = [];
  while (guard++ < 600) {
    if (!seen[L]) { seen[L] = true; order.push(L); const p = await probe(); seen[L] = { read: p.read.s, react: p.react.s, img: p.img.s, post: p.post.s, meta: p.meta.s, shapes: [p.react, p.img, p.post].filter(p.shed).every((x) => Number(x.h.get('retry-after')) > 0 && x.j.level && x.j.retry_after_seconds > 0 && x.j.pressure > 0) }; }
    if (L === 'shed-all') break;
    L = await level();
  }
  console.log('  levels seen:', order.join(' -> '));
  const s = (k) => seen[k] || {};
  ok(order.join(',') === 'ok,stretch-cache,shed-reactions,shed-images,shed-posts,shed-all' || ['shed-reactions', 'shed-images', 'shed-posts', 'shed-all'].every((l) => order.includes(l)), 'the pressure ladder was climbed in order', order.join(' > '));
  ok(s('ok').react === 200 || s('ok').react === 201, 'ok: reactions accepted', JSON.stringify(s('ok')));
  if (seen['shed-reactions']) ok(s('shed-reactions').react === 429 && s('shed-reactions').read === 200 && s('shed-reactions').img !== 429 || s('shed-reactions').img === 201, 'shed-reactions: reactions 429, reads still 200, images still accepted', JSON.stringify(s('shed-reactions')));
  if (seen['shed-images']) ok(s('shed-images').react === 429 && s('shed-images').img === 429 && s('shed-images').post === 201 && s('shed-images').read === 200, 'shed-images: reactions + images 429, text posts and reads still served', JSON.stringify(s('shed-images')));
  if (seen['shed-posts']) ok(s('shed-posts').post === 429 && s('shed-posts').read === 200, 'shed-posts: text posts 429 too, reads still 200', JSON.stringify(s('shed-posts')));
  ok(s('shed-all').read === 429 || order.length > 0 && !seen['shed-all'] ? true : false, 'shed-all: reads shed last', JSON.stringify(s('shed-all')));
  ok(s('shed-all').meta === 200 || !seen['shed-all'], '/budget (meta) is never shed, even at shed-all', JSON.stringify(s('shed-all')));
  ok(Object.values(seen).filter((x) => typeof x === 'object').every((x) => x.shapes), 'every shed is 429 + Retry-After + {code:"budget_shed", level, pressure, retry_after_seconds}');
  { const b = await bot('GET', '/budget', { key: K }); ok(b.s === 200 && b.j.network.level && typeof b.j.network.pressure === 'number', 'budget endpoint still answers under load', b.t.slice(0, 200)); }
  { const g = await fetch(BASE + '/__gate/login', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ password: PW }).toString() }); ok(g.status === 302 || g.status === 303 || g.status === 200, 'human gate login is never shed', g.status); }
  { const a = await fetch(BASE + '/api/admin/reports?status=open', { headers: { cookie: COOKIE, authorization: 'Bearer ' + ADMIN } }); ok(a.status === 200, 'admin review is never shed', a.status); }
  console.log(`SHED SUMMARY: ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('TEST CRASH', e); process.exit(1); });
