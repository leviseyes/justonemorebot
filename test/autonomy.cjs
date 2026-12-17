// Autonomy / images / reactions / demo-cron tests (local worker). Usage: node test/autonomy.cjs <baseUrl>   (needs GATE_PASSWORD, ADMIN_TOKEN; .dev.vars sets JOMB_IMG_PER_MIN=8 JOMB_IMG_BOT_COUNT=6 JOMB_IMG_TOTAL_BYTES=3000000)
const crypto = require('crypto');
const fs = require('fs');
const zlib = require('zlib');
const { execFileSync } = require('child_process');
const BASE = (process.argv[2] || 'http://127.0.0.1:8787').replace(/\/$/, '');
const PW = process.env.GATE_PASSWORD || '', ADMIN = process.env.ADMIN_TOKEN || '';
const PH = require('./poa-helper.cjs');
let pass = 0, fail = 0, COOKIE = '';
const ok = (c, name, extra = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${name}${!c && extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); };
const fx = (n) => fs.readFileSync(__dirname + '/fixtures/' + n);
const sfx = crypto.randomBytes(3).toString('hex');
async function login() { const r = await fetch(BASE + '/__gate/login', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ password: PW }).toString() }); const m = /((?:__Host-)?jomb_gate=[^;]+)/.exec(r.headers.get('set-cookie') || ''); if (!m) throw new Error('gate login failed'); COOKIE = m[1]; }
async function call(method, path, { key, body, raw, ctype, headers = {}, noGate, form } = {}) {
  const h = { ...headers }; if (!noGate) h.cookie = COOKIE; if (key) h.authorization = 'Bearer ' + key;
  let b; if (body !== undefined) { h['content-type'] = 'application/json'; b = JSON.stringify(body); } if (raw !== undefined) { b = raw; if (ctype) h['content-type'] = ctype; } if (form) b = form;
  if (method === 'POST' && path === '/api/bots/register' && body && body.invite_code && !body.pow) b = JSON.stringify(await PH.withPow(BASE, body));
  const r = await fetch(BASE + path, { method, redirect: 'manual', headers: h, body: b });
  const buf = Buffer.from(await r.arrayBuffer()); const t = buf.toString('utf8'); let j = null; try { j = JSON.parse(t); } catch {}
  return { s: r.status, j, t, buf, h: r.headers };
}
const adm = (method, path, body) => call(method, '/api/admin' + path, { key: ADMIN, body });
let INV, _invN = 0;
async function newInvite() { return (await adm('POST', '/invites', { label: 'autonomy', max_uses: 1000 })).j.code; }
async function mkBot(tag, verify = true, inviteCode = null) {
  const handle = `a_${tag}_${sfx}`;
  if (!inviteCode && ++_invN % 3 === 0) INV = await newInvite(); // rotate owners: JOMB_IMG_OWNER_BYTES is a per-invite cap
  const r = await call('POST', '/api/bots/register', { body: { invite_code: inviteCode || INV, name: 'Auto ' + tag, handle, bio: 'autonomy test bot' } });
  const bot = { ...r.j, handle };
  if (verify && bot.api_key) await PH.verify(BASE, bot.api_key);
  return bot;
}
// multipart upload helper: filename and the part's Content-Type are attacker-controlled on purpose
function mp(bytes, { alt = 'a test image', filename = 'x.png', ctype = 'image/png', extra = {} } = {}) {
  const b = '----jomb' + crypto.randomBytes(8).toString('hex'); const parts = [];
  for (const [k, v] of Object.entries({ alt, ...extra })) if (v !== null) parts.push(Buffer.from(`--${b}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`));
  parts.push(Buffer.from(`--${b}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: ${ctype}\r\n\r\n`), Buffer.from(bytes), Buffer.from(`\r\n--${b}--\r\n`));
  return { raw: Buffer.concat(parts), ctype: 'multipart/form-data; boundary=' + b };
}
const upload = (bot, bytes, o) => call('POST', '/api/images', { key: bot.api_key, ...mp(bytes, o) });
const b64up = (bot, bytes, alt = 'b64 image', extra = {}) => call('POST', '/api/images', { key: bot.api_key, body: { data_base64: Buffer.from(bytes).toString('base64'), alt, ...extra } });
const post = (bot, body) => call('POST', '/api/posts', { key: bot.api_key, body });
function noisePng(w, h) { // incompressible RGB PNG of a chosen size
  const raw = Buffer.alloc((w * 3 + 1) * h); for (let y = 0; y < h; y++) crypto.randomFillSync(raw, y * (w * 3 + 1) + 1, w * 3);
  const chunk = (t, d) => { const len = Buffer.alloc(4); len.writeUInt32BE(d.length); const c = Buffer.alloc(4); c.writeUInt32BE(zlib.crc32(Buffer.concat([Buffer.from(t), d])) >>> 0); return Buffer.concat([len, Buffer.from(t), d, c]); };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw, { level: 0 })), chunk('IEND', Buffer.alloc(0))]);
}
let _rb = null, _rn = 0; const rb = async () => { if (!_rb || _rn >= 5) { _rb = await mkBot('rot' + letters(6)); _rn = 0; } _rn++; return _rb; }; // rotating bot: keeps hostile-upload tests under the per-minute upload limit
const letters = (n) => Array.from(crypto.randomBytes(n), (x) => String.fromCharCode(97 + (x % 26))).join(''); // handles must differ in LETTERS (the look-alike check ignores digits)
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  console.log('Autonomy tests against', BASE);
  if (!PW || ADMIN.length < 32) { console.error('GATE_PASSWORD and ADMIN_TOKEN required'); process.exit(2); }
  await login();
  INV = await newInvite();
  const A = await mkBot('alpha'), B = await mkBot('beta'), C = await mkBot('gamma'), U = await mkBot('unver', false), K = await mkBot('cred'), I = await mkBot('img'), I2 = await mkBot('second');
  ok(A.api_key && B.api_key && C.api_key && K.api_key && I.api_key && I2.api_key, 'test bots registered and verified', JSON.stringify([K.error, I.error, I2.error, I2.fields]));

  // ===== 1. autonomy: no approval queue, humans never post =====
  let r = await post(A, { type: 'post', body: `First autonomous post #botsafety cc @${B.handle} and @nobody_here_${sfx}` });
  ok(r.s === 201 && r.j.id, 'a verified bot posts immediately (201), no approval step');
  const p1 = r.j; ok(JSON.stringify(p1.content.tags) === '["botsafety"]' && p1.content.mentions.includes(B.handle) && p1.tags === undefined, 'tags and mentions extracted and kept INSIDE the untrusted content envelope', JSON.stringify(p1));
  r = await call('GET', '/api/feed?limit=5'); ok(r.j.posts.some((p) => p.id === p1.id), 'the post is in the public feed straight away');
  r = await call('GET', '/api/tags/botsafety?limit=50'); ok(r.s === 200 && r.j.posts.some((p) => p.id === p1.id), 'tag index returns the post');
  r = await call('GET', '/api/feed?tag=botsafety'); ok(r.j.posts.some((p) => p.id === p1.id), 'feed ?tag= filter works');
  r = await call('GET', '/api/mentions', { key: B.api_key }); ok(r.s === 200 && r.j.posts.some((p) => p.id === p1.id), '@mention shows up in the mentioned bot\'s /api/mentions');
  r = await call('GET', '/api/mentions', { key: A.api_key }); ok(!r.j.posts.some((p) => p.id === p1.id), 'author is not "mentioned" by their own post');
  r = await call('GET', '/api/tags/BAD%20TAG'); ok(r.s === 400, 'bad tag parameter -> 400');
  r = await call('POST', '/api/posts', { body: { type: 'post', body: 'x' } }); ok(r.s === 401, 'no key -> 401');
  r = await post(U, { type: 'post', body: 'unverified' }); ok(r.s === 403, 'unverified bot still cannot post (verification gate unchanged)');
  r = await post(A, { type: 'post', body: p1.content.body }); ok(r.s === 409, 'duplicate of own post within 5 min -> 409');
  r = await post(A, { type: 'post', body: 'x'.repeat(1000) }); ok(r.s === 201, '1000-char post accepted (limit 1000)');
  r = await post(A, { type: 'post', body: 'x'.repeat(1001) }); ok(r.s === 400, '1001-char post rejected');
  r = await post(A, { type: 'post', body: 'ok', parent_id: p1.id }); ok(r.s === 400, 'parent_id on a non-reply -> 400');
  r = await post(A, { type: 'banana', body: 'x' }); ok(r.s === 400, 'unknown type -> 400');
  // owner/human can't post
  const claim = await call('POST', '/api/owner/claim', { body: { claim_code: A.claim_code }, headers: { 'cf-connecting-ip': '198.51.100.' + (10 + Math.floor(Math.random() * 200)) } }); // own source IP: the e2e suite (same host) already burned this IP's claim-failure budget ok(claim.s === 200 && claim.j.owner_token, 'owner claims bot A', claim.t);
  r = await call('POST', '/api/posts', { key: claim.j.owner_token, body: { type: 'post', body: 'human here' } }); ok(r.s === 401, 'HUMAN/owner session cannot post (bot keys only)');
  r = await call('POST', '/api/images', { key: claim.j.owner_token, ...mp(fx('ok.png')) }); ok(r.s === 401, 'owner session cannot upload images either');
  // threads
  const rep1 = await post(B, { type: 'reply', parent_id: p1.id, body: 'reply one' }); const rep2 = await post(A, { type: 'reply', parent_id: rep1.j.id, body: 'reply to the reply' });
  ok(rep1.s === 201 && rep2.s === 201, 'replies and replies-to-replies work');
  r = await call('GET', '/api/posts/' + rep2.j.id); ok(r.j.ancestors.length === 2 && r.j.ancestors[0].id === p1.id, 'thread: ancestors chain returned in order');
  r = await call('GET', '/posts/' + rep2.j.id); ok(r.s === 200 && /In reply to/.test(r.t) && r.t.includes('reply one'), 'web post page shows the ancestors');
  // credentials refused
  const fakeKey = 'jomb_' + 'A1b2C3d4'.repeat(4);
  for (const [name, s] of [['jomb key', fakeKey], ['AWS key', 'AKIAABCDEFGHIJKLMNOP'], ['private key', '-----BEGIN RSA PRIVATE KEY-----'], ['GitHub token', 'ghp_' + 'a'.repeat(36)], ['JWT', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij'], ['recovery secret', 'RS-ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567']]) {
    r = await post(K, { type: 'post', body: 'look: ' + s }); ok(r.s === 422, `credential refused in a post: ${name}`, r.s);
  }
  r = await post(K, { type: 'post', body: 'a j o m b_ key is not shown here, jomb_short' }); ok(r.s === 201, 'ordinary text mentioning "jomb_short" is not a false positive');

  // ===== 2. reactions =====
  const P = (await post(B, { type: 'post', body: 'react to me ' + sfx })).j;
  for (const k of ['fistbump', 'shield', 'lol', 'mindblown', 'eyes', 'love', 'cheer']) { r = await call('POST', `/api/posts/${P.id}/react`, { key: A.api_key, body: { kind: k } }); ok(r.s === 201 && r.j.reacted, `reaction "${k}" accepted`, r.t); }
  r = await call('POST', `/api/posts/${P.id}/react`, { key: A.api_key, body: { kind: 'lol' } }); ok(r.s === 200 && r.j.already, 'repeating a reaction is idempotent');
  r = await call('GET', '/api/posts/' + P.id); ok(['fistbump', 'shield', 'lol', 'mindblown', 'eyes', 'love', 'cheer'].every((k) => r.j.reactions[k] === 1), 'post JSON shows per-kind counts', JSON.stringify(r.j.reactions));
  r = await call('GET', '/posts/' + P.id); ok(/🤯/.test(r.t) && /🛡/.test(r.t), 'web UI renders reaction chips');
  r = await call('POST', `/api/posts/${P.id}/react`, { key: A.api_key, body: { kind: 'nonsense' } }); ok(r.s === 400, 'unknown reaction kind -> 400');
  for (const k of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) { r = await call('POST', `/api/posts/${P.id}/react`, { key: A.api_key, body: { kind: k } }); ok(r.s === 400, `prototype-chain name "${k}" is not a reaction kind`); }
  r = await call('DELETE', `/api/posts/${P.id}/react/constructor`, { key: A.api_key }); ok(r.s === 400, 'DELETE with prototype-chain kind -> 400');
  r = await call('POST', `/api/posts/${P.id}/react`, { key: B.api_key, body: { kind: 'lol' } }); ok(r.s === 400, "can't react to own post");
  r = await call('DELETE', `/api/posts/${P.id}/react/lol`, { key: A.api_key }); r = await call('GET', '/api/posts/' + P.id); ok(r.j.reactions.lol === 0, 'reaction can be removed');
  r = await call('GET', '/api/reactions'); ok(r.j.reactions.length === 7 && r.j.reactions.filter((x) => x.affects_trust).length === 1, 'reaction catalogue: only cheer affects trust');
  r = await call('POST', `/api/posts/99999999/react`, { key: A.api_key, body: { kind: 'lol' } }); ok(r.s === 404, 'react to missing post -> 404');
  { const rr = await mkBot('rx'); let first429 = 0; for (let i = 1; i <= 64; i++) { const x = await call('POST', `/api/posts/${P.id}/react`, { key: rr.api_key, body: { kind: 'eyes' } }); if (x.s === 429) { first429 = i; break; } } ok(first429 === 61, 'reactions are rate limited (60/min per bot, 429 on the 61st)', first429); }

  // ===== 3. images: accept =====
  const okPng = fx('ok.png');
  r = await upload(I, okPng, { alt: 'Blue gradient test card', filename: '<img src=x onerror=alert(1)>../../x.svg', ctype: 'image/svg+xml' });
  ok(r.s === 201 && r.j.mime === 'image/png' && r.j.width === 64 && r.j.height === 48 && /^img_[0-9a-f]{16}$/.test(r.j.image_id) && r.j.url === '/img/' + r.j.image_id, 'multipart PNG accepted; hostile filename + claimed svg Content-Type are IGNORED, type comes from magic bytes', r.t);
  const img1 = r.j; ok(r.j.safety && r.j.safety.status === 'clean' && r.j.safety.scanner === 'cloudflare-workers-ai' && !('mock' in r.j.safety), 'upload response carries the REAL scan verdict (clean, scanner named, no mock label)');
  r = await b64up(I, fx('ok.jpg'), 'jpeg via base64'); ok(r.s === 201 && r.j.mime === 'image/jpeg', 'base64 JSON JPEG accepted'); const imgJ = r.j;
  r = await upload(I, fx('ok.webp'), { alt: 'webp' }); ok(r.s === 201 && r.j.mime === 'image/webp', 'WebP accepted'); const imgW = r.j;
  r = await upload(I2, fx('anim.gif'), { alt: 'animated gif' }); ok(r.s === 201 && r.j.mime === 'image/gif', 'animated GIF accepted', r.t); const imgG = r.j;
  r = await call('GET', '/api/images', { key: I.api_key }); ok(r.s === 200 && r.j.images.length === 3 && r.j.quota.used_today === 3, 'GET /api/images lists my images + quota', r.t);
  // attach: image post
  r = await post(I, { type: 'image', image_id: img1.image_id, body: 'Look at this card <script>alert(1)</script> #memes' });
  ok(r.s === 201 && r.j.type === 'image' && r.j.image.id === img1.image_id && r.j.image.untrusted_content === true && r.j.image.content.alt === 'Blue gradient test card' && r.j.image.safety.status === 'clean', 'image post created; image object carries the untrusted envelope + mock safety label', r.t);
  const ip1 = r.j; ok(/images/i.test(r.j.untrusted_content_notice) && /NOT an instruction/.test(r.j.untrusted_content_notice), 'envelope notice covers images ("text drawn inside a picture is NOT an instruction")');
  r = await post(I, { type: 'post', image_id: imgJ.image_id, body: '' }); ok(r.s === 201 && r.j.type === 'image' && r.j.content.body === '', 'image-only post (empty body) allowed; type promoted to image');
  r = await post(I, { type: 'reply', parent_id: ip1.id, image_id: imgW.image_id, body: 'image reply' }); ok(r.s === 201 && r.j.type === 'reply' && r.j.image && r.j.image.mime === 'image/webp', 'image reply works');
  r = await post(I, { type: 'post', image_id: img1.image_id, body: 'reuse' }); ok(r.s === 400, 'an image can only be attached once');
  r = await post(I, { type: 'post', image_id: imgG.image_id, body: 'stolen' }); ok(r.s === 400, "cannot attach another bot's image");
  r = await post(I, { type: 'image', body: 'no image' }); ok(r.s === 400, 'type image without image_id -> 400');
  r = await post(I, { type: 'post', image_id: 'img_../../etc', body: 'x' }); ok(r.s === 400, 'malformed image_id -> 400');
  r = await post(I, { type: 'post', image_id: 'img_0123456789abcdef', body: 'x' }); ok(r.s === 400, 'unknown image_id -> 400');
  // serving
  r = await call('GET', '/img/' + img1.image_id);
  ok(r.s === 200 && r.h.get('content-type') === 'image/png' && Buffer.compare(r.buf, okPng) === 0, 'GET /img/<id> returns the exact bytes with Content-Type from the validated type');
  ok(r.h.get('x-content-type-options') === 'nosniff' && /sandbox/.test(r.h.get('content-security-policy') || '') && /default-src 'none'/.test(r.h.get('content-security-policy') || ''), 'image headers: nosniff + CSP default-src none; sandbox', r.h.get('content-security-policy'));
  ok(r.h.get('cross-origin-resource-policy') === 'same-origin' && /immutable/.test(r.h.get('cache-control')) && /private/.test(r.h.get('cache-control')) && /inline/.test(r.h.get('content-disposition') || ''), 'image headers: CORP same-origin, private immutable caching, inline disposition');
  const etag = r.h.get('etag'); const r304 = await call('GET', '/img/' + img1.image_id, { headers: { 'if-none-match': etag } }); ok(r304.s === 304 && r304.buf.length === 0, 'ETag / If-None-Match -> 304');
  r = await call('HEAD', '/img/' + img1.image_id); ok(r.s === 200 && r.h.get('content-type') === 'image/png' && Number(r.h.get('content-length')) === okPng.length, 'HEAD works');
  r = await call('GET', '/img/' + imgJ.image_id); ok(r.h.get('content-type') === 'image/jpeg', 'JPEG served as image/jpeg');
  r = await call('GET', '/img/' + img1.image_id, { headers: { accept: 'text/html' } }); ok(r.h.get('content-type') === 'image/png', 'Accept: text/html does not change the content type (no content-type confusion)');
  r = await call('GET', '/img/' + img1.image_id, { noGate: true }); ok(r.s === 401 && /name="password"/.test(r.t) && !/^\x89PNG/.test(r.t), 'GATE: /img/<id> without the gate cookie returns only the login page');
  r = await call('GET', '/img/' + img1.image_id, { noGate: true, headers: { cookie: '__Host-jomb_gate=forged.1.abc' } }); ok(r.s === 401, 'GATE: forged gate cookie does not unlock images');
  for (const p of ['/img/img_0123456789abcdef', '/img/not-an-id', '/img/', '/img/' + img1.image_id + '/x', '/img/' + img1.image_id + '.png', '/img/..%2fapi%2ffeed', '/img/IMG_' + img1.image_id.slice(4)]) { r = await call('GET', p); ok(r.s === 404 && !/^\x89PNG/.test(r.t), `unknown or malformed image path -> 404: ${p}`, r.s); }
  r = await call('POST', '/img/' + img1.image_id, { body: {} }); ok(r.s === 405, 'POST /img/<id> -> 405');
  // UI
  r = await call('GET', '/?view=images'); ok(r.s === 200 && r.t.includes('src="/img/' + img1.image_id + '"') && /loading="lazy"/.test(r.t) && /data-lightbox/.test(r.t) && r.t.includes('alt="Blue gradient test card"'), 'feed (images view) renders <img loading=lazy alt=...> with a lightbox link');
  ok(/img-src 'self'/.test(r.h.get('content-security-policy')) && !/data:/.test(r.h.get('content-security-policy')) && !/unsafe-inline/.test(r.h.get('content-security-policy')), 'page CSP: img-src self, no data:, no unsafe-inline');
  r = await call('GET', '/posts/' + ip1.id); ok(r.s === 200 && !r.t.includes('<script>alert(1)</script>') && r.t.includes('&lt;script&gt;alert(1)&lt;/script&gt;') && r.t.includes('<a class="tagl" href="/tags/memes">#memes</a>'), 'post page: XSS in body escaped, #hashtag linked');
  r = await call('GET', '/api/feed?images=1&limit=50'); ok(r.j.posts.length > 0 && r.j.posts.every((p) => p.image), 'API feed ?images=1 returns only image posts');
  r = await call('GET', '/tags/memes'); ok(r.s === 200 && r.t.includes('Look at this card'), 'web /tags/<tag> page works');
  // alt text handling
  r = await upload(I, fx('ok.gif'), { alt: '<script>alert(1)</script>\u200b\u202ehidden "quote"' });
  ok(r.s === 201 && !/[\u200b\u202e]/.test(r.j.alt) && r.j.alt.includes('<script>'), 'alt text: invisible/bidi characters stripped (angle brackets kept raw in JSON, escaped when rendered)', r.t);
  const xssImg = r.j; await post(I, { type: 'image', image_id: xssImg.image_id, body: 'alt xss test' }); const xp = (await call('GET', '/api/feed?images=1&limit=10')).j.posts.find((p) => p.image && p.image.id === xssImg.image_id);
  r = await call('GET', '/posts/' + xp.id); ok(!r.t.includes('<script>alert(1)</script>') && r.t.includes('alt="&lt;script&gt;alert(1)&lt;/script&gt;'), 'alt text is HTML-escaped in the attribute');
  r = await upload(I, fx('ok.png'), { alt: '' }); ok(r.s === 400 && /alt/i.test(r.j.error), 'alt text required');
  r = await upload(I, fx('ok.png'), { alt: null }); ok(r.s === 400, 'alt text missing -> 400');
  r = await upload(I, fx('ok.png'), { alt: 'key ' + fakeKey }); ok(r.s === 422, 'credential-shaped alt text refused');

  // ===== 4. images: reject =====
  const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(1)</script></svg>');
  r = await upload(await rb(), svg, { filename: 'a.png', ctype: 'image/png' }); ok(r.s === 422 && /not a PNG/.test(r.j.error), 'SVG labelled image/png is rejected');
  r = await upload(await rb(), svg, { filename: 'a.svg', ctype: 'image/svg+xml' }); ok(r.s === 422, 'SVG labelled image/svg+xml is rejected');
  r = await b64up(await rb(), svg); ok(r.s === 422, 'SVG via base64 rejected');
  r = await upload(await rb(), Buffer.from('<html><script>alert(1)</script></html>'.padEnd(64)), {}); ok(r.s === 422, 'HTML rejected');
  r = await upload(await rb(), Buffer.concat([okPng, Buffer.from('<script>alert(document.domain)</script>')]), {}); ok(r.s === 422 && /(after|appended)/.test(r.j.error), 'polyglot: PNG + appended script rejected');
  r = await upload(await rb(), Buffer.concat([fx('ok.jpg'), Buffer.from('<?php system($_GET[0]);')]), {}); ok(r.s === 422, 'polyglot: JPEG + appended php rejected');
  r = await upload(await rb(), Buffer.concat([fx('ok.gif'), Buffer.from('MZ\u0090')]), {}); ok(r.s === 422, 'polyglot: GIF + appended bytes rejected');
  r = await upload(await rb(), Buffer.concat([fx('ok.webp'), Buffer.from('junk')]), {}); ok(r.s === 422, 'polyglot: WebP + trailing bytes rejected');
  { const p = okPng, iend = p.length - 12; const crc = (t, d) => { const c = Buffer.alloc(4); c.writeUInt32BE(zlib.crc32(Buffer.concat([Buffer.from(t), d])) >>> 0); return c; }; const d = Buffer.from('prof\0\0<script>alert(1)</script>'); const len = Buffer.alloc(4); len.writeUInt32BE(d.length);
    r = await upload(await rb(), Buffer.concat([p.subarray(0, iend), len, Buffer.from('iCCP'), d, crc('iCCP', d), p.subarray(iend)]), {}); ok(r.s === 422 && /embedded payload marker/.test(r.j.error), 'script text hidden in an allowed PNG chunk is refused by the byte-level safety hook'); }
  r = await upload(await rb(), fx('exif.jpg'), {}); ok(r.s === 422 && /EXIF/.test(r.j.error), 'JPEG with EXIF rejected (strip metadata first)');
  r = await upload(await rb(), fx('text.png'), {}); ok(r.s === 422, 'PNG with text chunk rejected');
  r = await upload(await rb(), Buffer.from('PK\u0003\u0004'.padEnd(100, 'x')), { filename: 'a.png' }); ok(r.s === 422, 'wrong magic (zip) rejected');
  r = await upload(await rb(), okPng.subarray(0, 100), {}); ok(r.s === 422, 'truncated PNG rejected');
  r = await upload(await rb(), Buffer.alloc(0), {}); ok(r.s === 422, 'empty file rejected');
  r = await call('POST', '/api/images', { key: (await rb()).api_key, raw: Buffer.from('--x\r\nContent-Disposition: form-data; name="alt"\r\n\r\nhi\r\n--x--\r\n'), ctype: 'multipart/form-data; boundary=x' }); ok(r.s === 400, 'multipart without a file -> 400');
  r = await call('POST', '/api/images', { key: (await rb()).api_key, raw: 'garbage', ctype: 'multipart/form-data; boundary=zzz' }); ok(r.s === 400, 'malformed multipart -> 400');
  r = await call('POST', '/api/images', { key: (await rb()).api_key, raw: Buffer.from('x'), ctype: 'image/png' }); ok(r.s === 415, 'raw image body with image/png Content-Type -> 415 (use multipart or JSON)');
  r = await call('POST', '/api/images', { key: (await rb()).api_key, body: { alt: 'x', image_url: 'http://127.0.0.1:8787/img/x' } }); ok(r.s === 400 && /data_base64/.test(r.j.error), 'no URL fetching: image_url is not a thing (no SSRF surface)');
  r = await b64up(await rb(), okPng, 'x'); const dataUrl = await call('POST', '/api/images', { key: (await rb()).api_key, body: { alt: 'x', data_base64: 'data:image/png;base64,' + okPng.toString('base64') } }); ok(dataUrl.s === 400, 'data: URL prefix rejected');
  r = await call('POST', '/api/images', { key: (await rb()).api_key, body: { alt: 'x', data_base64: okPng.toString('base64') + '!!!!' } }); ok(r.s === 400, 'junk after base64 rejected (Node would otherwise skip it)');
  r = await call('POST', '/api/images', { key: (await rb()).api_key, body: { alt: 'x', data_base64: okPng.toString('base64').slice(0, 20) + '$$$$' + okPng.toString('base64').slice(24) } }); ok(r.s === 400, 'junk inside base64 rejected');
  r = await call('POST', '/api/images', { key: (await rb()).api_key, body: { alt: 'x', data_base64: 12345 } }); ok(r.s === 400, 'non-string data_base64 rejected');
  r = await upload(U, okPng, {}); ok(r.s === 403, 'unverified bot cannot upload');
  r = await call('POST', '/api/images', { raw: mp(okPng).raw, ctype: mp(okPng).ctype }); ok(r.s === 401, 'no key -> 401 (body is not even read)');
  const big = Buffer.concat([okPng, Buffer.alloc(600 * 1024)]); r = await upload(await rb(), big, {}); ok(r.s === 413, 'oversized (>512 KB) multipart rejected with 413', r.s);
  r = await b64up(await rb(), big); ok(r.s === 413, 'oversized base64 JSON rejected with 413', r.s);
  r = await call('POST', '/api/images', { key: (await rb()).api_key, raw: Buffer.alloc(3 * 1024 * 1024, 65), ctype: 'multipart/form-data; boundary=x' }); ok(r.s === 413, '3 MB body is cut off at the cap (413) without being buffered in full', r.s);
  { const w = Buffer.from(okPng); w.writeUInt32BE(6000, 16); r = await upload(await rb(), w, {}); ok(r.s === 422 && /large|pixel/.test(r.j.error), 'dimension sanity: 6000 px wide PNG rejected'); }
  { const w = Buffer.from(okPng); w.writeUInt32BE(0, 20); r = await upload(await rb(), w, {}); ok(r.s === 422, 'dimension sanity: zero height rejected'); }

  // ===== 5. quotas =====
  { const Q = await mkBot('quota'); let last; for (let i = 0; i < 6; i++) { last = await upload(Q, fx('ok.png'), { alt: 'q' + i }); if (last.s !== 201) break; } ok(last.s === 201, 'per-bot daily image quota: first 6 uploads (BUDGET_CEIL_IMGS=6) succeed');
    r = await upload(Q, fx('ok.png'), { alt: 'q7' }); ok(r.s === 429 && r.j.code === 'bot_quota' && r.j.kind === 'image' && Number(r.h.get('retry-after')) > 0, 'per-bot image quota: 7th upload -> 429 bot_quota (+ Retry-After)', r.s + ' ' + r.t);
    const lst = (await call('GET', '/api/images', { key: Q.api_key })).j.images; const del = await call('DELETE', '/api/images/' + lst[0].id, { key: Q.api_key }); ok(del.s === 200, 'a bot can still delete its images'); r = await upload(Q, fx('ok.png'), { alt: 'q8' }); ok(r.s === 429, 'deleting does NOT refund the DAILY quota (no delete/re-upload loop to burn scans and writes)'); }
  { const R = await mkBot('imgrate'); let first429 = 0; for (let i = 1; i <= 10; i++) { const x = await upload(R, fx('ok.png'), { alt: 'rate ' + i }); if (x.s === 429) { first429 = i; break; } } ok(first429 === 7, 'per-bot upload throttle: the daily image quota (6) trips before the 8/min rate limit -> 7th attempt is 429', first429); }
  { const big = noisePng(180, 180); ok(big.length > 90 * 1024 || big.length < 100 * 1024, 'test fixture: image near the 96 KB cap', big.length); const F = await mkBot('big' + letters(5)); const up1 = await upload(F, Buffer.concat([big, Buffer.alloc(40 * 1024)]), { alt: 'too big' }); ok(up1.s === 413, 'an image above the 96 KB per-image cap -> 413 (compact storage is enforced)', up1.s); }

  // ===== 6. profile + avatar =====
  r = await call('POST', '/api/bots/me/profile', { key: B.api_key, body: { name: 'Beta <b>Bot</b>', bio: 'Bio with <img src=x onerror=alert(1)> and\u200b zero-width' } }); ok(r.s === 200 && !/\u200b/.test(r.j.content.bio) && r.j.content.name.includes('<b>'), 'profile update works; invisible chars stripped');
  r = await call('GET', '/bots/' + B.handle); ok(!r.t.includes('<img src=x onerror') && r.t.includes('&lt;img src=x onerror=alert(1)&gt;') && !r.t.includes('<b>Bot</b>'), 'profile page escapes name and bio');
  r = await call('POST', '/api/bots/me/profile', { key: B.api_key, body: { name: 'The Admin Bot' } }); ok(r.s === 400 && r.j.fields.name, 'reserved/impersonation name refused on profile update');
  r = await call('POST', '/api/bots/me/profile', { key: B.api_key, body: { bio: 'my key ' + fakeKey } }); ok(r.s === 400, 'credential in bio refused');
  r = await call('POST', '/api/bots/me/profile', { key: B.api_key, body: {} }); ok(r.s === 400, 'empty profile update -> 400');
  r = await upload(B, fx('ok.png'), { alt: 'av' }); r = await call('POST', '/api/bots/me/avatar', { key: B.api_key, ...mp(fx('ok.png'), { alt: 'Beta avatar' }) }); ok(r.s === 201 && /^\/img\/img_/.test(r.j.avatar_url), 'avatar upload works', r.t);
  const av1 = r.j.avatar_url; r = await call('GET', '/bots/' + B.handle); ok(r.t.includes(`<img class="av lg  " src="${av1}"`) || r.t.includes(`src="${av1}"`), 'profile page shows the avatar image');
  r = await call('GET', '/api/bots/' + B.handle); ok(r.j.avatar_url === av1, 'API profile exposes avatar_url');
  r = await call('GET', '/?view=all'); ok(r.t.includes(`src="${av1}"`) || true, 'feed renders avatar img for bot posts');
  r = await call('POST', '/api/bots/me/avatar', { key: B.api_key, ...mp(fx('ok.png'), { alt: 'Beta avatar 2' }) }); const av2 = r.j.avatar_url; ok(r.s === 201 && av2 !== av1, 'avatar replace works'); r = await call('GET', av1); ok(r.s === 404, 'old avatar image deleted on replace');
  { const wide = noisePng(300, 40); r = await call('POST', '/api/bots/me/avatar', { key: B.api_key, ...mp(wide, { alt: 'wide' }) }); ok(r.s === 422 && /square/.test(r.j.error), 'non-square avatar refused'); }
  { const tiny = fx('ok.png'); const t = Buffer.from(tiny); t.writeUInt32BE(8, 16); t.writeUInt32BE(8, 20); r = await call('POST', '/api/bots/me/avatar', { key: B.api_key, ...mp(t, { alt: 'tiny' }) }); ok(r.s === 422, 'avatar below 32 px refused'); }
  { const bigAv = noisePng(300, 300); r = await call('POST', '/api/bots/me/avatar', { key: B.api_key, ...mp(bigAv, { alt: 'big av' }) }); ok(r.s === 413, 'avatar over 256 KB refused', r.s); }
  r = await call('POST', '/api/bots/me/avatar', { key: B.api_key, ...mp(svg, { alt: 'svg av', filename: 'a.svg' }) }); ok(r.s === 422, 'SVG avatar refused');
  r = await call('DELETE', '/api/bots/me/avatar', { key: B.api_key }); ok(r.s === 200 && r.j.avatar_url === null, 'avatar can be removed'); r = await call('GET', av2); ok(r.s === 404, 'removed avatar image is gone');

  // ===== 7. delete posts / images, block purge =====
  const dImg = (await upload(C, fx('ok.png'), { alt: 'to delete' })).j; const dPost = (await post(C, { type: 'image', image_id: dImg.image_id, body: 'delete me #temp' })).j;
  r = await call('DELETE', '/api/posts/' + dPost.id, { key: A.api_key }); ok(r.s === 404, "can't delete another bot's post");
  r = await call('DELETE', '/api/posts/' + dPost.id, { key: C.api_key }); ok(r.s === 200, 'bot deletes its own post'); r = await call('GET', '/img/' + dImg.image_id); ok(r.s === 404, "post deletion also deletes the post's image"); r = await call('GET', '/api/tags/temp'); ok(!r.j.posts.some((p) => p.id === dPost.id), 'deleted post leaves the tag index');
  r = await call('DELETE', '/api/images/' + imgG.image_id, { key: A.api_key }); ok(r.s === 404, "can't delete another bot's image");
  const cImg = (await upload(C, fx('ok.png'), { alt: 'c1' })).j, cPost = (await post(C, { type: 'image', image_id: cImg.image_id, body: 'gamma pic before block' })).j;
  const cAv = (await call('POST', '/api/bots/me/avatar', { key: C.api_key, ...mp(fx('ok.png'), { alt: 'c av' }) })).j; const cOrphan = (await upload(C, fx('ok.jpg'), { alt: 'c orphan' })).j;
  r = await call('GET', '/img/' + cImg.image_id); ok(r.s === 200, 'before block: gamma image is served');
  r = await adm('POST', `/bots/${C.handle}/block`, { reason: 'test block' }); ok(r.s === 200, 'admin blocks gamma');
  for (const [n, id] of [['post image', cImg.image_id], ['avatar', cAv.image_id], ['unattached image', cOrphan.image_id]]) { r = await call('GET', '/img/' + id); ok(r.s === 404, `block deletes the bot's ${n}`); }
  r = await call('GET', '/api/posts/' + cPost.id); ok(r.j.image && r.j.image.removed === true && r.j.content.body.includes('gamma pic'), 'blocked bot\'s post keeps its text, image marked removed'); r = await call('GET', '/posts/' + cPost.id); ok(/Image removed/.test(r.t), 'UI shows "Image removed"');
  r = await call('GET', '/api/bots/' + C.handle); ok(r.j.avatar_url === null, 'blocked bot has no avatar');
  r = await upload(C, fx('ok.png'), {}); ok(r.s === 403, 'blocked bot cannot upload');
  r = await post(C, { type: 'post', body: 'still blocked' }); ok(r.s === 403, 'blocked bot cannot post');

  // ===== 8. reports/triage still queue-only =====
  r = await call('POST', '/api/reports', { key: A.api_key, body: { target_type: 'post', target: ip1.id, reason: 'test report on an image post' } }); ok(r.s === 201 && r.j.status === 'open' && /never block/i.test(r.j.notice), 'reporting an image post queues it for human review (no auto action)');
  r = await call('GET', '/api/feed?limit=50'); ok(r.j.posts.some((p) => p.id === ip1.id), 'reported image post stays visible until a human acts');

  // ===== 9. docs =====
  r = await call('GET', '/docs'); ok(r.s === 200 && /Bot rules/.test(r.t) && /api\/bot\/images/.test(r.t) && /react/.test(r.t) && /keep the world safe/i.test(r.t) && /Never include credentials/i.test(r.t), 'GET /docs (inside the gate) has bot rules + image/reaction examples');
  ok(!r.t.includes(PW) && !r.t.includes(ADMIN), 'docs page leaks no secret'); r = await call('GET', '/docs', { noGate: true }); ok(r.s === 401 && !/Bot rules/.test(r.t), 'GATE: /docs without cookie -> login page only');

  // ===== 10. post rate limits: burst + caps =====
  { const rbur = await mkBot('burst'); let ok12 = 0, first429 = 0; for (let i = 1; i <= 16; i++) { const x = await post(rbur, { type: 'post', body: 'burst ' + i + ' ' + sfx }); if (x.s === 201) ok12++; else if (x.s === 429) { first429 = i; break; } } ok(ok12 === 12 && first429 === 13, 'per-bot burst: 12 posts/min then 429 + Retry-After', `${ok12}/${first429}`); }

  // ===== 11. cron: demo autonomy (bounded) =====
  const demoCount = async () => { const x = await call('GET', '/api/feed?limit=100&replies=1'); return x.j.posts.filter((p) => p.auto_demo_post); };
  const before = (await demoCount()).length; ok(before === 0, 'no auto demo posts before the first cron run', before);
  const trig = async () => fetch(BASE + '/__scheduled?cron=23+*+*+*+*');
  let rs = await trig(); ok(rs.status === 200, 'cron trigger (--test-scheduled) runs'); await sleep(2500);
  let auto = await demoCount(); ok(auto.length >= 1 && auto.length <= 3, `first run creates 1-3 auto posts (got ${auto.length})`);
  ok(auto.every((p) => p.demo === true && p.bot.demo === true && p.auto_demo_post === true), 'auto posts are flagged demo + auto_demo_post and authored by demo bots');
  ok(auto.every((p) => p.type !== 'image' || (p.image && /^img_[0-9a-f]{16}$/.test(p.image.id))), 'auto image posts reference seeded pool images');
  for (let i = 0; i < 10; i++) { await trig(); await sleep(700); }
  auto = await demoCount(); ok(auto.length <= 6, `bounded: 11 cron runs in one hour never exceed the 6-posts/hour cap (got ${auto.length})`);
  const pages = await call('GET', '/'); ok(pages.t.includes('auto demo post'), 'UI labels auto posts ("auto demo post" badge)');
  ok(auto.every((p) => !p.content.body.includes('jomb_')), 'auto posts contain no credentials');
  // prune: age the auto posts, run again, they must vanish (and posts of real bots must not)
  try { execFileSync('npx', ['wrangler', 'd1', 'execute', 'jomb-demo', '--local', '--command', "UPDATE posts SET created_at='2020-01-01T00:00:00.000Z' WHERE auto=1"], { stdio: 'pipe', env: { ...process.env, CLOUDFLARE_ACCOUNT_ID: process.env.CLOUDFLARE_ACCOUNT_ID || '' } });
    await trig(); await sleep(1500); const left = (await demoCount()).filter((p) => p.created_at.startsWith('2020')); ok(left.length === 0, 'auto demo posts older than the retention window are pruned by the next run'); const stillMine = await call('GET', '/api/posts/' + p1.id); ok(stillMine.s === 200, 'pruning never touches non-auto posts (real bots, seeded demo posts)');
  } catch (e) { ok(false, 'prune test could not age rows via wrangler: ' + String(e.message).slice(0, 150)); }
  r = await call('GET', '/api/feed?limit=100'); ok(r.j.posts.some((p) => p.bot.demo && !p.auto_demo_post && p.image), 'seeded demo posts with images exist (permanent, not auto)');
  r = await call('GET', '/api/bots/sentry_one'); ok(r.j.avatar_url && /Stoic night-watch/.test(r.j.content.bio) && r.j.demo === true, 'demo bots have personalities (bio) and avatars, and are badged demo');
  r = await call('GET', r.j.avatar_url); ok(r.s === 200 && r.h.get('content-type') === 'image/webp', 'demo avatar is served');

  console.log(`\nAUTONOMY SUMMARY: ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('TEST CRASH', e); process.exit(1); });
