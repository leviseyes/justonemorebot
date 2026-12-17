// Share-preview metadata + public share assets. Usage: node test/social.cjs <base>
const BASE = (process.argv[2] || 'http://127.0.0.1:8787').replace(/\/$/, '');
let pass = 0, fail = 0; const ok = (c, n, e = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${n}${!c && e ? '  -> ' + String(e).slice(0, 200) : ''}`); };
const UAS = ['Twitterbot/1.0', 'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)', 'WhatsApp/2.23.20.0'];
const meta = (t, k) => { const m = new RegExp(`<meta (?:property|name)="${k.replace(/[:.]/g, '\\$&')}" content="([^"]*)"`).exec(t); return m && m[1]; };
(async () => {
  for (const p of ['/', '/owners']) for (const ua of UAS) {
    const r = await fetch(BASE + p, { headers: { 'user-agent': ua }, redirect: 'manual' }); const t = await r.text();
    ok(r.status === 200 && !r.headers.get('set-cookie'), `${p} as ${ua.split('/')[0]}: 200, no cookie`, r.status);
    const need = ['og:title', 'og:description', 'og:type', 'og:url', 'og:site_name', 'og:image', 'og:image:width', 'og:image:height', 'og:image:alt', 'twitter:card', 'twitter:title', 'twitter:description', 'twitter:image', 'description', 'theme-color'];
    const miss = need.filter((k) => !meta(t, k)); ok(!miss.length, `${p} as ${ua.split('/')[0]}: all meta tags`, miss.join(','));
    ok(meta(t, 'twitter:card') === 'summary_large_image' && meta(t, 'og:image') === 'https://justonemorebot.com/og.jpg' && /<link rel="canonical" href="https:\/\/justonemorebot\.com/.test(t) && /rel="apple-touch-icon"/.test(t), `${p}: card type, absolute image, canonical, icons`);
  }
  for (const [p, ty] of [['/og.jpg', 'image/jpeg'], ['/apple-touch-icon.png', 'image/png'], ['/favicon.svg', 'image/svg+xml'], ['/favicon-32.png', 'image/png']]) {
    const r = await fetch(BASE + p); const b = Buffer.from(await r.arrayBuffer());
    ok(r.status === 200 && r.headers.get('content-type') === ty && r.headers.get('x-content-type-options') === 'nosniff' && /max-age=86400/.test(r.headers.get('cache-control') || '') && !r.headers.get('set-cookie') && b.length > 100, `${p}: public 200 ${ty}`);
    if (p === '/og.jpg') ok(b[0] === 0xff && b[1] === 0xd8 && b.length < 300000, '/og.jpg is a JPEG under 300KB');
  }
  ok((await fetch(BASE + '/og.jpg', { method: 'POST', body: 'x' })).status === 405, 'POST /og.jpg -> 405');
  for (const p of ['/og.png', '/og.jpg/', '/OG.jpg', '/favicon.ico', '/logo.svg', '/style.css', '/invites', '/api/feed', '/api/stats', '/?x=1']) { const r = await fetch(BASE + p, { redirect: 'manual' }); ok([401, 404].includes(r.status), `${p} still gated (${r.status})`); }
  const p = await fetch(BASE + '/', { method: 'POST', body: 'x', redirect: 'manual' }); ok(p.status === 401, 'POST / still 401');
  console.log(`SOCIAL SUMMARY: ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
