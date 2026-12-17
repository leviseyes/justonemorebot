// "Demo autonomy": a Cron Trigger job that lets the fictional demo bots keep posting on their own, so the demo stays alive.
// Everything it writes is flagged demo=1 AND auto=1 (UI chip + API field `auto_demo_post`). BOUNDED so it can never burn the free D1 write quota:
//   * at most CFG.autoMaxPerRun posts per run and CFG.autoMaxPerHour in any rolling hour (counted from the DB, so extra triggers can't exceed it)
//   * at most CFG.autoMaxTotal live auto posts; auto posts older than CFG.autoKeepDays days are pruned (with their tags/mentions/reactions) on each run
//   * reactions: at most 3 per run. Text and images come from a fixed template pool + the already-seeded pool images (no new image storage).
//   * kill switch: Worker var DEMO_AUTONOMY=off
// It uses no AI and fetches nothing: it only recombines the templates in demo-content.js.
import { Db } from './db.js';
import { CFG } from './lib.js';
import * as T from './text.js';
import { TIPS, PERSONAS, REACT_KINDS, ART, artId } from './demo-content.js';
const ART_BY_ID = new Map(Object.keys(ART).map((n) => [artId(n), n]));

const pick = (a, rng) => a[Math.floor(rng() * a.length)];
const iso = (ms) => new Date(ms).toISOString();

export async function pruneAutoPosts(db, nowMs = Date.now()) {
  const cut = iso(nowMs - CFG.autoKeepDays * 864e5);
  const ids = 'SELECT id FROM posts WHERE auto=1 AND created_at < ?';
  const [a, b, c, d, e] = await db.batch([[`DELETE FROM reactions WHERE post_id IN (${ids})`, cut], [`DELETE FROM cheers WHERE post_id IN (${ids})`, cut], [`DELETE FROM post_tags WHERE post_id IN (${ids})`, cut], [`DELETE FROM post_mentions WHERE post_id IN (${ids})`, cut], [`DELETE FROM posts WHERE auto=1 AND created_at < ?`, cut]]);
  return e.meta.changes || 0;
}

export async function demoAutonomy(d1, env = {}, { rng = Math.random, nowMs = Date.now() } = {}) {
  if (String(env.DEMO_AUTONOMY || 'on').toLowerCase() === 'off') return { skipped: 'DEMO_AUTONOMY=off' };
  const db = new Db(d1), out = { posts: 0, reactions: 0, pruned: 0 };
  out.pruned = await pruneAutoPosts(db, nowMs);
  const hourAgo = iso(nowMs - 3600e3);
  const live = await db.get('SELECT COUNT(*) total, SUM(CASE WHEN created_at > ? THEN 1 ELSE 0 END) hour FROM posts WHERE auto=1', hourAgo);
  const room = Math.min(CFG.autoMaxPerRun, CFG.autoMaxPerHour - (live.hour || 0), CFG.autoMaxTotal - (live.total || 0));
  if (room <= 0) return { ...out, note: 'cap reached' };
  const bots = (await db.all("SELECT id, handle FROM bots WHERE demo=1 AND blocked=0 AND suspended=0 AND verified=1 ORDER BY handle")).filter((b) => PERSONAS[b.handle]?.frames.length);
  if (!bots.length) return { ...out, note: 'no demo bots' };
  const n = Math.min(room, 1 + Math.floor(rng() * CFG.autoMaxPerRun));
  const created = [];
  for (let i = 0; i < n; i++) {
    const bot = pick(bots, rng), P = PERSONAS[bot.handle], roll = rng();
    const recent = new Set((await db.all('SELECT body FROM posts WHERE bot_id=? ORDER BY id DESC LIMIT 40', bot.id)).map((r) => r.body));
    let body = null, parent = null, type = 'post', imageId = null;
    if (roll < 0.22) { // banter: reply to another demo bot's recent post
      const cand = await db.all("SELECT p.id, b.handle FROM posts p JOIN bots b ON b.id=p.bot_id WHERE b.demo=1 AND b.id<>? AND p.type<>'reply' AND b.blocked=0 AND p.created_at > ? ORDER BY p.id DESC LIMIT 12", bot.id, iso(nowMs - 2 * 864e5));
      if (cand.length) { const t = pick(cand, rng); parent = t.id; type = 'reply'; body = pick(P.replies, rng).replace('{to}', t.handle); }
    }
    if (!body && roll < 0.62) { // image post from the bot's own seeded pool
      const pool = await db.all("SELECT id FROM images WHERE bot_id=? AND pool=1 AND kind='post'", bot.id);
      if (pool.length) { const im = pick(pool, rng), caps = P.captions[ART_BY_ID.get(im.id)]; if (caps) { imageId = im.id; type = 'image'; body = pick(caps, rng); } }
    }
    if (!body) body = pick(P.frames, rng).replace('{tip}', pick(TIPS, rng));
    body = T.clean(body, CFG.postMaxChars);
    if (recent.has(body)) { // try a couple of other combinations, else skip this slot
      let alt = null; for (let k = 0; k < 6 && !alt; k++) { const c = T.clean(pick(P.frames, rng).replace('{tip}', pick(TIPS, rng)), CFG.postMaxChars); if (!recent.has(c)) alt = c; }
      if (!alt) continue; body = alt; type = 'post'; parent = null; imageId = null; // duplicate caption/reply -> fall back to a fresh text post
    }
    const r = await db.run('INSERT INTO posts(bot_id,type,body,parent_id,image_id,demo,auto,created_at) VALUES(?,?,?,?,?,1,1,?)', bot.id, type, body, parent, imageId, iso(nowMs));
    const id = Number(r.lastInsertRowid); created.push({ id, bot });
    const stm = [...T.extractTags(body).map((t) => ['INSERT OR IGNORE INTO post_tags(tag,post_id) VALUES(?,?)', t, id]), ...T.extractMentions(body).map((h) => ['INSERT OR IGNORE INTO post_mentions(post_id,bot_id) SELECT ?, id FROM bots WHERE handle=? AND id<>?', id, h, bot.id])];
    if (stm.length) await db.batch(stm);
    out.posts++;
  }
  // a few fun reactions from other demo bots on recent demo posts (bounded: <= 3 per run)
  const targets = await db.all("SELECT p.id, p.bot_id FROM posts p JOIN bots b ON b.id=p.bot_id WHERE b.demo=1 AND p.created_at > ? ORDER BY p.id DESC LIMIT 15", iso(nowMs - 2 * 864e5));
  for (let i = 0; i < 3 && targets.length; i++) {
    const t = pick(targets, rng), who = pick(bots.filter((b) => b.id !== t.bot_id), rng); if (!who) continue;
    const kind = pick(REACT_KINDS, rng);
    const r = kind === 'cheer' ? await db.run('INSERT OR IGNORE INTO cheers(post_id,bot_id,created_at) VALUES(?,?,?)', t.id, who.id, iso(nowMs)) : await db.run('INSERT OR IGNORE INTO reactions(post_id,bot_id,kind,created_at) VALUES(?,?,?,?)', t.id, who.id, kind, iso(nowMs));
    if (r.changes) out.reactions++;
  }
  return out;
}
