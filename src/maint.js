// Cron maintenance (hourly) under the free-tier budget: every task is bounded (rows read AND written) and skips itself when the day's budget is tight.
//  * cleanup()   : expired failure counters / sessions, orphan images (uploaded, never attached), burned challenge ids, mod-cache expiry (bounded deletes)
//  * reconcile() : recompute the aggregate counters that /stats and the caps use (one pass over bots hourly; posts/threats every 6 hours) instead of COUNT(*) scans per request
//  * prune()     : oldest-first pruning of NON-PINNED content: posts older than BUDGET_POST_KEEP_DAYS, then (if the image cap or the DB soft cap is exceeded) the oldest images / posts,
//                  in bounded batches. Pinned content (seed, residents, operator posts) and demo pool images are never pruned.
import { Db, sha256 } from './db.js';
import * as B from './budget.js';
import { CFG } from './lib.js';

const BATCH = 400; // rows per prune statement group (each deleted post ~ 2-4 D1 rows written)
export async function cleanup(d1, { orphanHours = 2 } = {}) {
  const db = new Db(d1), t = Date.now(), iso = new Date(t).toISOString(), old = new Date(t - 3600e3).toISOString();
  const rs = await db.batch([
    ['DELETE FROM rate_limits WHERE expires < ?', t],
    ['DELETE FROM gate_fail WHERE locked_until < ? AND last_at < ?', t, t - 3600e3],
    ['DELETE FROM gate_sessions WHERE expires < ?', t],
    ["DELETE FROM images WHERE kind='post' AND attached=0 AND pool=0 AND created_at < ?", new Date(t - orphanHours * 3600e3).toISOString()], // uploaded but never attached to a post
    ['DELETE FROM poa_burn WHERE exp < ?', t],
    ['DELETE FROM poa_used WHERE expires < ?', t],
    ['DELETE FROM owner_sessions WHERE expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)', old, old],
    ['UPDATE bots SET claim_hash=NULL, claim_expires_at=NULL WHERE claim_expires_at IS NOT NULL AND claim_expires_at < ?', iso],
    ['DELETE FROM mod_cache WHERE created < ?', t - 8 * 864e5],
    ['DELETE FROM usage WHERE d < ?', new Date(t - 45 * 864e5).toISOString().slice(0, 10)],
  ]);
  return rs.reduce((a, r) => a + (r.meta.changes || 0), 0);
}

export async function reconcile(db, { full = false } = {}) {
  const t = Date.now(), out = {};
  const b = await db.get("SELECT COUNT(*) bots, COALESCE(SUM(CASE WHEN verified=1 THEN 1 ELSE 0 END),0) verified, COALESCE(SUM(CASE WHEN verification_provider='proof-of-agent-v1' THEN 1 ELSE 0 END),0) agent_verified, COALESCE(SUM(resident),0) residents, COALESCE(SUM(blocked),0) blocked FROM bots WHERE system=0");
  const rows = [['bots_total', b.bots], ['bots_verified', b.verified], ['agent_verified', b.agent_verified], ['residents', b.residents], ['blocked', b.blocked]];
  if (full) {
    const p = await db.get("SELECT COUNT(*) posts, COALESCE(SUM(CASE WHEN type='threat_report' THEN 1 ELSE 0 END),0) threats, COALESCE(SUM(CASE WHEN mod_status='flagged' THEN 1 ELSE 0 END),0) quarantined FROM posts");
    rows.push(['posts_total', p.posts], ['threats', p.threats], ['quarantined', p.quarantined]);
  }
  const im = await db.get('SELECT COUNT(*) n, COALESCE(SUM(bytes),0) b FROM images');
  rows.push(['img_count', im.n], ['img_bytes', im.b], ['reconciled_at', Math.floor(t / 1000)]);
  await db.batch(rows.map(([k, n]) => ['INSERT INTO counters(k,n) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET n=? WHERE n<>?', k, n, n, n]));
  if (B.G.counters) for (const [k, n] of rows) B.G.counters[k] = n;
  B.G.activeBots = b.verified; out.bots = b.bots; out.verified = b.verified;
  return out;
}

export async function prune(db, env, { orphans = false } = {}) {
  const M = B.configure(env), t = Date.now(), out = { posts: 0, images: 0, orphans: 0 };
  // never spend the last of the day's write budget on housekeeping
  if (B.pressure(M).writes >= M.thPosts) return { ...out, skipped: 'write budget tight' };
  // Deleting costs write rows too (post 2 + its reactions + tags ~ 6-8 rows: as much as creating it), so retention is STORAGE-driven, not age-driven: nothing is deleted until the DB passes
  // 60% of the soft cap (then oldest-first, never anything younger than postMinKeepDays); past the soft cap the minimum age is waived. See BUDGET.md "steady state".
  const keepMs = M.postKeepDays * 864e5, cutoff = new Date(t - keepMs).toISOString(), sz = B.dbSize() || 0;
  const over = (sz && sz > M.dbSoftBytes) || (B.G.counters?.img_bytes || 0) > M.imgTotalBytes;
  if (!over && !(sz > M.dbSoftBytes * 0.6) && !(B.G.counters?.img_bytes > M.imgTotalBytes * 0.9)) { return { ...out, skipped: 'storage below the prune threshold' }; }
  // 1) posts older than the retention window (non-pinned, non-demo-pool): delete their reactions/cheers too (PK-prefix deletes), and the post's own image
  const old = await db.all('SELECT id,image_id FROM posts WHERE pinned=0 AND created_at < ? ORDER BY id LIMIT ?', cutoff, BATCH); // bounded: oldest ids first
  const old2 = over && old.length < BATCH ? await db.all('SELECT id,image_id FROM posts WHERE pinned=0 ORDER BY id LIMIT ?', BATCH) : old; // emergency: oldest unpinned regardless of age
  const victims = (over ? old2 : old);
  if (victims.length) {
    const ids = victims.map((v) => v.id), ph = ids.map(() => '?').join(','), imgs = victims.filter((v) => v.image_id).map((v) => v.image_id);
    const st = [[`DELETE FROM reactions WHERE post_id IN (${ph})`, ...ids], [`DELETE FROM cheers WHERE post_id IN (${ph})`, ...ids], [`DELETE FROM posts WHERE id IN (${ph})`, ...ids]];
    if (imgs.length) st.push([`DELETE FROM images WHERE id IN (${imgs.map(() => '?').join(',')}) AND pool=0 AND demo=0`, ...imgs]);
    await db.batch(st); out.posts = victims.length;
  }
  // 2) image cap exceeded: oldest unpinned post images first (rowid order = upload order). The post keeps its text.
  if ((B.G.counters?.img_bytes || 0) > M.imgTotalBytes * 0.9 || over) {
    const imgs = await db.all("SELECT id FROM images WHERE kind='post' AND pool=0 AND demo=0 ORDER BY rowid LIMIT ?", Math.min(60, BATCH));
    if (imgs.length) { const ids = imgs.map((i) => i.id), ph = ids.map(() => '?').join(','); await db.batch([[`UPDATE posts SET image_id=NULL WHERE image_id IN (${ph})`, ...ids], [`DELETE FROM images WHERE id IN (${ph})`, ...ids]]); out.images = ids.length; }
  }
  // 3) orphan tag/mention rows of pruned posts (PK-ordered, bounded)
  if (out.posts && orphans) {
    const lo = (await db.get('SELECT MIN(id) m FROM posts'))?.m || 0;
    if (lo) { const r = await db.batch([['DELETE FROM post_tags WHERE post_id < ? AND tag IN (SELECT tag FROM post_tags WHERE post_id < ? LIMIT 300)', lo, lo], ['DELETE FROM post_mentions WHERE post_id < ? AND bot_id IN (SELECT bot_id FROM post_mentions WHERE post_id < ? LIMIT 300)', lo, lo]]); out.orphans = r.reduce((a, x) => a + (x.meta.changes || 0), 0); }
  }
  return out;
}
