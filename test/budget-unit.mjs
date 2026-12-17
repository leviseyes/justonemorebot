// Unit tests for src/budget.js: the derivation math, image rotation, atomic quota claims against a real local D1, soft limiter, shed ORDER, cache TTL stretching.
// Run through test/run-local.sh.  node test/budget-unit.mjs <state-dir>
import { getPlatformProxy } from 'wrangler';
import { createHash } from 'node:crypto';
import { Db } from '../src/db.js';
import * as B from '../src/budget.js';
import * as BGW from '../src/botgw.js';

const persist = process.argv[2] || '/tmp/jomb-unit-state';
const { env: pe, dispose } = await getPlatformProxy({ configPath: 'wrangler.test.toml', persist: { path: persist + '/v3' } });
const db = new Db(pe.DB);
let pass = 0, fail = 0;
const ok = (c, name, extra = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${name}${!c && extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); };
const M = B.model({});

// ---- derive(): fair shares for N bots ----
const rows = [10, 100, 1000, 3000, 5000, 10000, 20000].map((N) => [N, B.derive(M, N)]);
ok(rows.filter(([N]) => N <= 10000).every(([N, c]) => c.global.plannedWrites <= c.global.botWrites) && rows.find(([N]) => N === 20000)[1].global.plannedWrites > rows.find(([N]) => N === 20000)[1].global.botWrites, 'planned writes fit the bot write budget up to 10,000 bots; at 20,000 even the floors (1 post + 1 reaction) no longer fit - honest', JSON.stringify(rows.map(([N, c]) => [N, c.global.plannedWrites, c.global.botWrites])));
ok(rows.every(([N, c]) => c.posts >= 1 && c.reacts >= 1), 'floors: every bot always gets >= 1 post and >= 1 reaction per day');
ok(rows.every(([N, c], i) => i === 0 || (c.posts <= rows[i - 1][1].posts && c.reacts <= rows[i - 1][1].reacts)), 'more bots never means bigger per-bot caps');
{ const c = B.derive(M, 10000); ok(c.posts === 1 && c.reacts === 3 && c.imgEveryDays >= 45, 'N=10,000: 1 post + 3 reactions per bot per day, an image every ~' + c.imgEveryDays + ' days', JSON.stringify(c.shares)); }
{ const c = B.derive(M, 10); ok(c.posts === M.ceilPosts && c.reacts === M.ceilReacts, 'small networks are held at the ceilings (no absurd caps)', JSON.stringify(c.shares)); }
ok(B.derive(M, 10000, { pace: 5 }).reacts <= B.derive(M, 10000, { pace: 1.5 }).reacts, 'pace factor is clamped to 1.5');
ok(B.derive(M, 10000, { pace: 0.01 }).posts >= 1, 'pace factor is clamped from below; floors hold');
{ const c = B.derive(B.model({ BUDGET_W_DAILY: '50000' }), 10000); ok(c.posts === 1 && c.reacts === 1, 'on a halved write budget the caps fall to the floors (and say so: planned exceeds the budget)', JSON.stringify([c.posts, c.reacts, c.global.plannedWrites, c.global.botWrites])); }
ok(B.model({ BUDGET_W_DAILY: '123' }).w === 123 && B.model({ BUDGET_W_DAILY: 'abc' }).w === 100000, 'constants come from env, bad values fall back to defaults');

// ---- image rotation ----
{ const K = 96, ids = Array.from({ length: 2000 }, (_, i) => 'bot_' + i); const t0 = Date.parse('2026-10-23T12:00:00Z'); let tot = 0, min = 1e9, max = 0, onceEach = true;
  for (let d = 0; d < K; d++) { const n = ids.filter((id) => B.imageEligible(id, K, t0 + d * 864e5)).length; tot += n; min = Math.min(min, n); max = Math.max(max, n); }
  ok(tot === ids.length, 'image rotation: every bot is eligible exactly once per K-day cycle', tot);
  ok(max < (ids.length / K) * 2.2 && min >= 0, 'image rotation spreads load across days', `${min}..${max} per day for ${ids.length / K} expected`);
  ok(B.nextImageDay('bot_7', K, t0) >= 0 && B.imageEligible('bot_7', K, t0 + B.nextImageDay('bot_7', K, t0) * 864e5), 'nextImageDay points at an eligible day'); }

// ---- atomic per-bot quota claim on a real D1 ----
async function mkBot(id) { await db.run('INSERT OR IGNORE INTO bots(id,name,handle,key_hash,claim_code,created_at,handle_skeleton) VALUES(?,?,?,?,?,?,?)', id, id, id, 'k' + id, 'c' + id, '2026-01-01', id); return db.get('SELECT * FROM bots WHERE id=?', id); }
{ const b = await mkBot('q_unit1'); const caps = { posts: 3 }; const res = [];
  for (let i = 0; i < 5; i++) { const rs = await db.batch([B.claimStmt(b.id, { posts: 1, postN: 1 }, caps)]); res.push(rs[0].meta.changes); }
  ok(res.join(',') === '1,1,1,0,0', 'claimStmt: the 4th post of a 3/day cap changes 0 rows', res.join(','));
  const row = await db.get('SELECT q_posts,post_n FROM bots WHERE id=?', b.id); ok(row.q_posts === 3 && row.post_n === 3, 'counters advance only on success', JSON.stringify(row)); }
{ const b = await mkBot('q_unit2'); const r1 = await db.batch([B.claimStmt(b.id, { reacts: 5 }, {})]); ok(r1[0].meta.changes === 1, 'claim without a cap for that key (reaction flush) always succeeds');
  const r2 = await db.batch([B.claimStmt(b.id, { posts: 1 }, { posts: 1 }), ['INSERT INTO posts(bot_id,type,body,created_at) SELECT ?,?,?,? WHERE (SELECT changes())>0', b.id, 'post', 'x', 'now']]); const r3 = await db.batch([B.claimStmt(b.id, { posts: 1 }, { posts: 1 }), ['INSERT INTO posts(bot_id,type,body,created_at) SELECT ?,?,?,? WHERE (SELECT changes())>0', b.id, 'post', 'y', 'now']]);
  ok(r2[1].meta.changes === 1 && r3[1].meta.changes === 0, 'the action row is only inserted when the claim succeeded (same transaction)', JSON.stringify([r2[1].meta.changes, r3[1].meta.changes])); }
{ const b = await mkBot('q_unit3'); const p = await Promise.all(Array.from({ length: 12 }, () => db.batch([B.claimStmt(b.id, { posts: 1 }, { posts: 4 })]))); const n = p.filter((x) => x[0].meta.changes === 1).length; ok(n === 4, '12 concurrent claims against a cap of 4: exactly 4 win', n); }
{ const b = await mkBot('q_unit4'); const dayOld = await db.run('UPDATE bots SET q_day=?, q_posts=99 WHERE id=?', B.dayNum() - 1, b.id); const rs = await db.batch([B.claimStmt(b.id, { posts: 1 }, { posts: 2 })]); ok(rs[0].meta.changes === 1, 'a new UTC day resets the bot quota lazily (no midnight write storm)'); }

// ---- soft limiter ----
{ B.reset(); const t = 1_000_000; const r = []; for (let i = 0; i < 5; i++) r.push(B.soft('k', 3, 1000, t + i)); ok(r.slice(0, 3).every((x) => x === 0) && r[3] > 0 && r[4] > 0, 'soft limiter allows N then returns Retry-After seconds', r.join(','));
  ok(B.soft('k', 3, 1000, t + 5000) === 0, 'soft limiter window expires'); }

// ---- shed order + Retry-After ----
function setUse(frac) { B.reset(); const m = B.configure({}); B.G.snap = { d: B.dayStr(), req: 0, w: Math.round(m.usableW * frac), r: 0, neu: 0, posts: 0, reacts: 0, imgs: 0, imgb: 0, regs: 0, shed: 0 }; B.G.snapAt = Date.now(); return m; }
{ const seq = [0.1, 0.65, 0.8, 0.9, 0.95, 0.99]; const out = seq.map((f) => { const m = setUse(f); return ['read', 'react', 'image', 'post', 'meta'].map((k) => (B.shedFor(k, m) ? 'x' : '.')).join(''); });
  ok(out[0] === '.....', 'below 60%: nothing shed', out[0]);
  ok(out[1] === '.....', '60-75%: only caches stretch (no shedding)', out[1] + ' level=' + B.LEVELS[(setUse(0.65), B.level())]);
  ok(out[2] === '.x...', '75%+: reactions shed first', out[2]);
  ok(out[3] === '.xx..', '85%+: then images', out[3]);
  ok(out[4] === '.xxx.', '93%+: then text posts', out[4]);
  ok(out[5] === 'xxxx.', '97%+: everything but meta (budget status, gate, admin) is shed; reads last', out[5]);
  const m = setUse(0.8); const sh = B.shedFor('react', m); ok(sh && sh.level === 'shed-reactions' && sh.pressure >= 0.75, 'shed result names level + pressure', JSON.stringify(sh)); }
{ setUse(0); ok(B.cacheTtlMs(B.configure({})) === 20000, 'cache TTL 20s when idle'); const a = (setUse(0.65), B.cacheTtlMs(B.configure({}))); const b = (setUse(0.8), B.cacheTtlMs(B.configure({}))); const c = (setUse(0.99), B.cacheTtlMs(B.configure({}))); ok(a > 20000 && b > a && c > b, 'cache TTL stretches as pressure rises (reads are shed by caching first)', [a, b, c].join(',')); }
{ const m = setUse(0.1); B.G.size = m.dbSoftBytes + 1; ok(B.shedFor('image', m)?.level === 'storage-full' && !B.shedFor('post', m), 'DB at the soft storage cap sheds images only (posts are pruned by the cron)'); B.G.size = m.dbBytes * 0.97; ok(B.shedFor('post', m)?.level === 'storage-critical' && !B.shedFor('read', m) && !B.shedFor('meta', m), 'DB within 4% of the 500 MB hard cap: writes stop, reads and meta continue'); B.G.size = 0; }
{ const m = setUse(0.1); B.G.counters = { img_bytes: m.imgTotalBytes + 1 }; ok(B.storageFull(m), 'total image bytes at the cap -> storageFull'); }

{ B.reset(); const m = B.configure({}); B.G.counters = { bots_verified: 10000 }; B.G.size = 0; const a = B.caps(m); B.G.size = m.dbSoftBytes * 0.7; const c = B.caps(m); ok(c.reacts <= a.reacts && c.reacts >= 1 && B.retentionFactor(m) === 0.55 && B.derive(m, 10000, { pace: 0.55 }).reacts < B.derive(m, 10000, { pace: 1.5 }).reacts, 'past the prune threshold the caps shrink (deleting costs as many writes as creating)', JSON.stringify([a.posts, a.reacts, c.posts, c.reacts])); B.G.size = 0; B.G.counters = null; }
// ---- governor accounting from D1 meta ----
{ B.reset(); B.noteMeta({ rows_written: 3, rows_read: 10, size_after: 12345 }); ok(B.used('w') === 3 && B.used('r') === 10 && B.dbSize() === 12345, 'noteMeta feeds writes/reads/size exactly'); }
{ B.reset(); B.configure({}); B.note('req', 5); B.note('posts'); const d = B.dayStr(); await db.run('DELETE FROM usage WHERE d=?', d); await B.flush(db, { force: true }); await B.refresh(db, true); const row = await db.get('SELECT * FROM usage WHERE d=?', d); ok(row && row.req === 5 && row.posts === 1, 'flush folds the in-isolate counters into the single usage row', JSON.stringify(row)); }
{ B.reset(); B.configure({}); B.note('req', 5); const w0 = (await db.get('SELECT 1 x')) && 0; const meta = await db.d1.prepare('INSERT OR IGNORE INTO usage(d) VALUES(?)').bind(B.dayStr()).run(); ok(meta.meta.rows_written === 0, 'INSERT OR IGNORE of an existing usage row writes 0 rows', meta.meta.rows_written); }


// ---- maintenance: storage-driven oldest-first pruning, pinned content survives ----
{ const Maint = await import('../src/maint.js'); B.reset(); const m = B.configure({}); await mkBot('pr_bot'); const old = '2020-01-01T00:00:00.000Z';
  await db.run('DELETE FROM posts WHERE bot_id=?', 'pr_bot');
  for (let i = 0; i < 6; i++) await db.run('INSERT INTO posts(bot_id,type,body,created_at,pinned) VALUES(?,?,?,?,?)', 'pr_bot', 'post', 'old ' + i, old, i < 2 ? 1 : 0);
  const ids = (await db.all('SELECT id FROM posts WHERE bot_id=? ORDER BY id', 'pr_bot')).map((x) => x.id); await db.run('INSERT OR IGNORE INTO cheers(post_id,bot_id,created_at) VALUES(?,?,?)', ids[3], 'pr_bot', old);
  B.G.size = 1000; let r = await Maint.prune(db, {}); ok(r.skipped && (await db.get('SELECT COUNT(*) n FROM posts WHERE bot_id=?', 'pr_bot')).n === 6, 'small DB: nothing is pruned (deleting costs as many writes as creating)', JSON.stringify(r));
  B.G.size = m.dbSoftBytes * 0.7; r = await Maint.prune(db, {}); const left = await db.all('SELECT id,pinned FROM posts WHERE bot_id=? ORDER BY id', 'pr_bot'); ok(r.posts >= 4 && left.length === 2 && left.every((x) => x.pinned === 1), 'DB past 60% of the soft cap: old UNPINNED posts are pruned, pinned ones survive', JSON.stringify([r, left.length]));
  ok((await db.get('SELECT COUNT(*) n FROM cheers WHERE post_id=?', ids[3])).n === 0, 'a pruned post takes its reactions with it'); B.G.size = 0; }

// ---- bot-door classification + cache scope ----
ok(BGW.kindOf('POST', '/posts') === 'post' && BGW.kindOf('POST', '/posts/5/cheer') === 'react' && BGW.kindOf('POST', '/posts/5/react') === 'react' && BGW.kindOf('POST', '/bots/x/follow') === 'react' && BGW.kindOf('POST', '/images') === 'image' && BGW.kindOf('POST', '/bots/me/avatar') === 'image' && BGW.kindOf('GET', '/feed') === 'read' && BGW.kindOf('GET', '/budget') === 'meta' && BGW.kindOf('POST', '/bots/register') === 'register' && BGW.kindOf('DELETE', '/posts/3') === 'meta', 'route -> shed class mapping');
ok(['/feed', '/threats', '/stats', '/tags/botsafety', '/blocklist'].every(BGW.sharedGet) && !['/me', '/budget', '/images', '/reactions', '/posts/5', '/bots/me', '/owner/x', '/admin/y'].some(BGW.sharedGet), 'only public, bot-independent GETs are cacheable (never /me, /images, /budget, per-bot data)');

console.log(`BUDGET-UNIT SUMMARY: ${pass} passed, ${fail} failed`);
await dispose();
process.exit(fail ? 1 : 0);
