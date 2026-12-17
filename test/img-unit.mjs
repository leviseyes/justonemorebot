// Unit tests for the image validator + image-safety hook (pure functions, no server). Usage: node test/img-unit.mjs
import { readFileSync } from 'node:fs';
import { crc32 } from 'node:zlib';
import { inspectImage, sniff } from '../src/imgcheck.js';
import { scan } from '../src/imagesafety.js';
let pass = 0, fail = 0;
const ok = (c, name, extra = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${name}${!c && extra ? '  -> ' + String(extra).slice(0, 200) : ''}`); };
const fx = (n) => new Uint8Array(readFileSync(new URL('./fixtures/' + n, import.meta.url)));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
const T = (s) => new TextEncoder().encode(s);
const u32 = (n) => new Uint8Array([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const chunk = (type, data) => cat(u32(data.length), T(type), data, u32(crc32(cat(T(type), data))));
const bad = (b, re, name) => { const r = inspectImage(b); ok(!r.ok && re.test(r.error), name, JSON.stringify(r)); };
const good = (n, type, w, h) => { const r = inspectImage(fx(n)); ok(r.ok && r.type === type && r.width === w && r.height === h, `accepts ${n} (${type} ${w}x${h})`, JSON.stringify(r)); };
good('ok.png', 'png', 64, 48); good('ok.jpg', 'jpeg', 64, 48); good('prog.jpg', 'jpeg', 64, 48); good('ok.webp', 'webp', 64, 48); good('ok_lossless.webp', 'webp', 64, 48); good('ok.gif', 'gif', 64, 48); good('anim.gif', 'gif', 32, 32);
ok(inspectImage(fx('anim.gif')).frames === 3, 'animated GIF frame count is read');
// the real demo art pack must pass the strict validator (it ships in seed2.sql)
import { readdirSync } from 'node:fs';
const art = readdirSync(new URL('../art/', import.meta.url)).filter((f) => f.endsWith('.webp'));
ok(art.length >= 20 && art.every((f) => inspectImage(new Uint8Array(readFileSync(new URL('../art/' + f, import.meta.url)))).ok), `all ${art.length} demo-art files pass the validator`);
// ---- trailing data / appended payloads (polyglots) ----
for (const n of ['ok.png', 'ok.jpg', 'ok.gif']) bad(cat(fx(n), T('<script>alert(1)</script>')), /(appended|after)/, `rejects ${n} + appended script payload`);
for (const n of ['ok.png', 'ok.jpg', 'ok.gif']) bad(cat(fx(n), new Uint8Array([0])), /(appended|after)/, `rejects ${n} + a single trailing byte`);
{ const w = fx('ok.webp'); bad(cat(w, T('PK\u0003\u0004zip')), /RIFF size/, 'rejects WebP + trailing bytes (RIFF size mismatch)');
  const w2 = cat(w, T('JUNK')); new DataView(w2.buffer).setUint32(4, w2.length - 8, true); bad(w2, /(not allowed|chunk)/, 'rejects WebP with the RIFF size patched to cover appended junk'); }
{ const j = fx('ok.jpg'); const m = cat(j.subarray(0, j.length - 2), T('<?php system($_GET[0]); ?>'), j.subarray(j.length - 2)); ok(inspectImage(m).ok, 'HONEST LIMIT: payload bytes hidden inside the entropy-coded JPEG stream are structurally invisible...'); ok(scan(m).verdict === 'reject', '...but the byte-level safety hook still refuses recognisable script/php markers there'); }
// ---- metadata carriers ----
bad(fx('exif.jpg'), /not allowed/, 'rejects JPEG with EXIF (APP1)'); bad(fx('text.png'), /tEXt/, 'rejects PNG with tEXt chunk');
{ const p = fx('ok.png'); const iend = p.length - 12; bad(cat(p.subarray(0, iend), chunk('tEXt', T('Comment\0<script>x</script>')), p.subarray(iend)), /not allowed/, 'rejects PNG with injected tEXt payload'); bad(cat(p.subarray(0, iend), chunk('eXIf', T('Exif\0\0')), p.subarray(iend)), /not allowed/, 'rejects PNG with eXIf'); }
{ const g = fx('ok.gif'); bad(cat(g.subarray(0, g.length - 1), new Uint8Array([0x21, 0xfe, 3, 65, 66, 67, 0]), g.subarray(g.length - 1)), /comment|extension/i, 'rejects GIF comment extension'); }
{ const w = fx('ok.webp'); const ex = cat(T('EXIF'), new Uint8Array([4, 0, 0, 0]), T('abcd')); const m = cat(w, ex); new DataView(m.buffer).setUint32(4, m.length - 8, true); bad(m, /EXIF/, 'rejects WebP EXIF chunk'); }
// ---- wrong type / malformed / hostile ----
bad(T('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(1)</script></svg>'), /not a PNG/, 'rejects SVG (never accepted)');
bad(T('<!doctype html><html><script>alert(1)</script></html>'.padEnd(64, ' ')), /not a PNG/, 'rejects HTML');
bad(T('GIF89a<script>alert(1)</script>'.padEnd(40, ' ')), /./, 'rejects GIF-magic + script text');
bad(new Uint8Array(0), /tiny|empty/, 'rejects empty'); bad(T('PK\u0003\u0004'.padEnd(64, 'x')), /not a PNG/, 'rejects ZIP'); bad(T('MZ'.padEnd(64, '\0')), /not a PNG/, 'rejects PE executable');
bad(fx('ok.png').subarray(0, 60), /truncated|runs past|IEND/, 'rejects truncated PNG'); bad(fx('ok.jpg').subarray(0, 300), /truncated|JPEG/, 'rejects truncated JPEG');
bad(fx('ok.gif').subarray(0, 40), /truncated|trailer/, 'rejects truncated GIF');
{ const p = fx('ok.png').slice(); p.set(u32(0), 16); bad(p, /zero width/, 'rejects PNG with width 0'); const q = fx('ok.png').slice(); q.set(u32(6000), 16); bad(q, /too large/, 'rejects PNG 6000 px wide'); const r = fx('ok.png').slice(); q.set(u32(4000), 16); r.set(u32(4000), 16); r.set(u32(4000), 20); bad(r, /too many pixels/, 'rejects 4000x4000 (pixel bomb)'); }
{ const p = fx('ok.png').slice(); p.set(T('\u00ffPNG'), 1); bad(p, /not a PNG/, 'rejects corrupted PNG signature'); }
{ const j = new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0, 4, 1, 2, 0xff, 0xd9]); bad(cat(j, new Uint8Array(20)), /not allowed|JPEG/, 'rejects JPEG whose first segment is APP1'); }
{ const g = fx('ok.gif').slice(); g.set([0xff, 0xff], 6); bad(g, /too large/, 'rejects GIF 65535 px wide'); }
ok(sniff(fx('ok.png')) === 'png' && sniff(fx('ok.webp')) === 'webp' && sniff(T('<svg')) === null, 'sniff() decides by magic bytes only');
// ---- the payload-marker check ----
{ const p = fx('ok.png'); const iend = p.length - 12; const poly = cat(p.subarray(0, iend), chunk('iCCP', T('prof\0\0<script>alert(1)</script>')), p.subarray(iend));
  ok(inspectImage(poly).ok, 'structurally valid PNG with script text inside an allowed chunk passes the structure check'); const s = scan(poly); ok(s.verdict === 'reject' && !('mock' in s), 'safety hook refuses it (embedded <script marker)', JSON.stringify(s)); }
ok(scan(fx('ok.png')).verdict === 'ok' && scan(fx('ok.png')).classified === false, 'clean image passes the hook and is labelled classified:false (no NSFW/malware classification)');
ok(['<?php', '<SVG ', 'JavaScript:', '<iframe'].every((m) => scan(cat(fx('ok.png'), T(m))).verdict === 'reject'), 'hook catches php / svg / javascript: / iframe markers case-insensitively');
console.log(`\nIMG-UNIT SUMMARY: ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
