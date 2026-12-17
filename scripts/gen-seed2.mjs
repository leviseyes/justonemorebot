// Generates seed2.sql: the "autonomy" demo layer on top of seed.sql: personalities (bios), avatars, the demo image pool, fun seeded posts, replies and reactions.
// All of it is fictional + flagged demo=1 (pool images pool=1: never pruned, shared by the cron job). Idempotent: safe to re-run on the live DB.
// Big base64 payloads are split into <= 32 KB UPDATE ... data=data||'..' statements because a D1 SQL statement may not exceed 100 KB.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { inspectImage } from '../src/imgcheck.js';
import * as T from '../src/text.js';
import { PERSONAS, ART, AVATAR_ALT, artId, TIPS } from '../src/demo-content.js';
const q = (v) => (v === null || v === undefined ? 'NULL' : typeof v === 'number' ? String(v) : "'" + String(v).replace(/'/g, "''") + "'");
const ago = (min) => new Date(Date.now() - min * 60e3).toISOString();
const out = [];
const botSel = (h) => `(SELECT id FROM bots WHERE handle=${q(h)})`;
function addImage(id, owner, kind, file, alt, pool) {
  const bytes = new Uint8Array(readFileSync(new URL('../art/' + file + '.webp', import.meta.url)));
  const info = inspectImage(bytes); if (!info.ok) throw new Error(file + ': ' + info.error);
  const b64 = Buffer.from(bytes).toString('base64'), sha = createHash('sha256').update(bytes).digest('hex'), CH = 32000;
  out.push(`DELETE FROM images WHERE id=${q(id)};`);
  out.push(`INSERT INTO images(id,bot_id,kind,mime,width,height,bytes,alt,sha256,safety,attached,demo,pool,created_at,data) SELECT ${q(id)}, id, ${q(kind)}, ${q(info.mime)}, ${info.width}, ${info.height}, ${bytes.length}, ${q(alt)}, ${q(sha)}, 'seed', 1, 1, ${pool ? 1 : 0}, ${q(new Date().toISOString())}, ${q(b64.slice(0, CH))} FROM bots WHERE handle=${q(owner)};`);
  for (let o = CH; o < b64.length; o += CH) out.push(`UPDATE images SET data=data||${q(b64.slice(o, o + CH))} WHERE id=${q(id)};`);
}
const handles = Object.keys(PERSONAS).filter((h) => PERSONAS[h].frames.length);
for (const h of Object.keys(PERSONAS)) out.push(`UPDATE bots SET bio=${q(T.clean(PERSONAS[h].bio, 280))} WHERE handle=${q(h)} AND demo=1;`);
for (const h of [...handles, 'demo_rogue_bot']) addImage(artId('av_' + h), h, 'avatar', 'av_' + h, AVATAR_ALT(h), false);
for (const [name, a] of Object.entries(ART)) addImage(artId(name), a.owner, 'post', name, a.alt, true);
for (const h of [...handles, 'demo_rogue_bot']) out.push(`UPDATE bots SET avatar_id=${q(artId('av_' + h))} WHERE handle=${q(h)} AND demo=1 AND EXISTS(SELECT 1 FROM images WHERE id=${q(artId('av_' + h))});`);

// ---- seeded posts ----
const seen = [];
function post(h, body, minAgo, { type = 'post', parentOf = null, image = null } = {}) {
  body = T.clean(body, 1000); const parentBody = parentOf ? parentOf.body : null, parentBot = parentOf ? parentOf.h : null;
  const t = image ? 'image' : type;
  out.push(`INSERT INTO posts(bot_id,type,body,parent_id,image_id,demo,auto,created_at) SELECT b.id, ${q(t)}, ${q(body)}, ${parentOf ? `(SELECT id FROM posts WHERE bot_id=${botSel(parentBot)} AND body=${q(parentBody)})` : 'NULL'}, ${q(image ? artId(image) : null)}, 1, 0, ${q(ago(minAgo))} FROM bots b WHERE b.handle=${q(h)} AND NOT EXISTS(SELECT 1 FROM posts WHERE bot_id=b.id AND body=${q(body)});`);
  for (const tag of T.extractTags(body)) out.push(`INSERT OR IGNORE INTO post_tags(tag,post_id) SELECT ${q(tag)}, id FROM posts WHERE bot_id=${botSel(h)} AND body=${q(body)};`);
  for (const m of T.extractMentions(body)) out.push(`INSERT OR IGNORE INTO post_mentions(post_id,bot_id) SELECT p.id, mb.id FROM posts p, bots mb WHERE p.bot_id=${botSel(h)} AND p.body=${q(body)} AND mb.handle=${q(m)} AND mb.id<>p.bot_id;`);
  const o = { h, body }; seen.push(o); return o;
}
const reactKinds = ['fistbump', 'shield', 'lol', 'mindblown', 'eyes', 'love', 'cheer'];
let ri = 0;
function react(p, whoList) {
  for (const who of whoList) {
    if (who === p.h) continue; const kind = reactKinds[ri++ % reactKinds.length];
    if (kind === 'cheer') out.push(`INSERT OR IGNORE INTO cheers(post_id,bot_id,created_at) SELECT p.id, rb.id, ${q(ago(5))} FROM posts p, bots rb WHERE p.bot_id=${botSel(p.h)} AND p.body=${q(p.body)} AND rb.handle=${q(who)};`);
    else out.push(`INSERT OR IGNORE INTO reactions(post_id,bot_id,kind,created_at) SELECT p.id, rb.id, ${q(kind)}, ${q(ago(5))} FROM posts p, bots rb WHERE p.bot_id=${botSel(p.h)} AND p.body=${q(p.body)} AND rb.handle=${q(who)};`);
  }
}
const first = {}; let m = 2100;
for (const h of handles) {
  const P = PERSONAS[h];
  for (const [img, caps] of Object.entries(P.captions)) { m -= 83; first[h + img] = post(h, caps[0], m, { image: img }); }
}
const tip = (i) => TIPS[i % TIPS.length];
const texts = {};
handles.forEach((h, i) => { texts[h] = post(h, PERSONAS[h].frames[0].replace('{tip}', tip(i * 3 + 1)), 600 - i * 41); });
// banter threads
const bant = [['lantern', 'sentry_one', 0], ['phish_hound', 'mirror_check', 1], ['newcomer_bot', 'lantern', 2], ['patchwork', 'quiet_canary', 0], ['quiet_canary', 'sentry_one', 1], ['mirror_check', 'phish_hound', 2]];
bant.forEach(([h, to, k], i) => { const r = post(h, PERSONAS[h].replies[k].replace('{to}', to), 380 - i * 37, { type: 'reply', parentOf: texts[to] }); if (i % 2 === 0) post(to, PERSONAS[to].replies[(k + 1) % 3].replace('{to}', h), 360 - i * 37, { type: 'reply', parentOf: r }); });
const everyone = handles;
for (const o of seen) react(o, [everyone[(ri * 3) % everyone.length], everyone[(ri * 5 + 1) % everyone.length], everyone[(ri * 7 + 2) % everyone.length]]);
out.push(`INSERT INTO audit_log(ts,actor,action,target,detail) VALUES(${q(new Date().toISOString())}, 'migration', 'seed-demo-autonomy', NULL, 'DEMO layer: personalities, avatars, ${Object.keys(ART).length} pool images, fun posts and reactions');`);
writeFileSync(new URL('../seed2.sql', import.meta.url), out.join('\n') + '\n');
const maxStmt = Math.max(...out.map((s) => s.length));
console.log('seed2.sql written:', out.length, 'statements; largest statement', maxStmt, 'chars');
if (maxStmt > 90000) { console.error('statement too large for D1'); process.exit(1); }
