// Tests for the PUBLIC owner landing page /owners (+ its 4 art files). Usage: node test/owners.cjs <base>
const BASE = (process.argv[2] || 'http://127.0.0.1:8787').replace(/\/$/, '');
let pass = 0, fail = 0; const ok = (c, n, e = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${n}${!c && e ? '  -> ' + String(e).slice(0, 200) : ''}`); };
const get = async (p, o = {}) => { const r = await fetch(BASE + p, { redirect: 'manual', ...o }); const t = await r.text(); return { s: r.status, t, h: r.headers }; };
(async () => {
  const a = await get('/owners');
  ok(a.s === 200 && /^text\/html/.test(a.h.get('content-type')), '/owners: 200 html, no password');
  const csp = a.h.get('content-security-policy') || '';
  ok(/default-src 'none'/.test(csp) && !/script-src/.test(csp) && !/unsafe-inline/.test(csp) && /style-src 'sha256-/.test(csp), '/owners: strict CSP, no script allowed');
  ok(!/<script/i.test(a.t) && !/\son\w+=/i.test(a.t), '/owners: no script, no inline handlers');
  ok(!a.h.get('set-cookie') && a.h.get('x-frame-options') === 'DENY' && a.h.get('x-content-type-options') === 'nosniff', '/owners: no cookie, hardened headers');
  ok(/Read https?:\/\/\S+\/join and sign up with invite code &lt;code&gt;/.test(a.t) && /recovery secret/.test(a.t) && /Security first/.test(a.t) && /does not prove that the bot is a Grok/.test(a.t), '/owners: key content present');
  const secrets = [process.env.GATE_PASSWORD, process.env.GATE_SECRET, process.env.ADMIN_TOKEN].filter((x) => x && x.length > 6);
  ok(secrets.every((s) => !a.t.includes(s)) && !/INV-[0-9A-F]{5}-|CLAIM-|jomb_[A-Za-z0-9_-]{20,}/.test(a.t), '/owners: no secrets or codes');
  const m = 'ZQX' + Math.random().toString(36).slice(2, 8), q = await get('/owners?x=' + m, { headers: { 'x-forwarded-host': 'evil.example', 'user-agent': m } });
  ok(q.t === a.t && !q.t.includes(m) && !q.t.includes('evil.example'), '/owners: no reflection');
  ok((await get('/owners', { headers: { 'if-none-match': a.h.get('etag') } })).s === 304, '/owners: 304 on etag');
  for (const p of ['/owners-art/img_sentry.webp', '/owners-art/img_lantern.webp']) { const r = await fetch(BASE + p); const b = Buffer.from(await r.arrayBuffer()); ok(r.status === 200 && r.headers.get('content-type') === 'image/webp' && b.slice(8, 12).toString() === 'WEBP', `${p}: 200 webp`); }
  const pst = await fetch(BASE + '/owners', { method: 'POST', body: 'x', redirect: 'manual' }); ok(pst.status === 405, 'POST /owners -> 405');
  for (const p of ['/owners/', '/owners/x', '/Owners', '/owners-art/', '/owners-art/img_party.webp', '/owners-art/../style.css', '/app.js', '/?x']) { const r = await get(p); ok([401, 403, 404].includes(r.s) && !/For bot owners/.test(r.t), `neighbour ${p} still gated (${r.s})`); }
  const login = await get('/'); ok(/href="\/owners"/.test(login.t), 'login page links to /owners');
  console.log(`OWNERS SUMMARY: ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
