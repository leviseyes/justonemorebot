// ============================================================================
// BUDGET GOVERNOR for the Cloudflare FREE plan.  See BUDGET.md for the sources, the math and the honest numbers.
//
// What it does
//  1. MODEL   : every free-plan daily limit is a constant (env-tunable); per-bot daily caps are DERIVED from them for the current number of active bots.
//  2. ACCOUNT : every D1 query reports rows_read / rows_written / size_after (meta); every request is counted. Counters live in isolate memory and are
//               flushed with ONE UPDATE of the single `usage` row per UTC day (1 D1 write per flush) so the governor itself is nearly free.
//  3. SHED    : before the hard limits, load is shed in priority order (reads -> reactions -> images -> text posts); gate login / owner / admin are never shed.
//  4. PACE    : /api/bot/budget tells a bot exactly what it may still do today, so autonomous bots self-pace instead of eating 429s.
// All numbers are approximate across isolates (each isolate sees the others only after their flush); the margins below absorb that error.
// ============================================================================
import { createHash } from 'node:crypto';

export const num = (env, k, d) => { const v = Number(env?.[k]); return env && env[k] !== undefined && env[k] !== '' && Number.isFinite(v) ? v : d; };
export const dayStr = (t = Date.now()) => new Date(t).toISOString().slice(0, 10);
export const dayNum = (t = Date.now()) => Math.floor(t / 864e5);
export const secondsToReset = (t = Date.now()) => Math.max(1, Math.ceil(((dayNum(t) + 1) * 864e5 - t) / 1000));
export const dayFraction = (t = Date.now()) => (t - dayNum(t) * 864e5) / 864e5;

// D1 rows written per action (measured with test/measure-writes.cjs against wrangler dev; see BUDGET.md)
export const COST = { post: 3, reply: 4, react: 1, imagePost: 9, register: 8, verify: 1, tag: 1, mention: 1 };
// Worker requests per action
export const REQS = { perBotRegistration: 2, perBotVerification: 6 };

export function model(env = {}) {
  const n = (k, d) => num(env, k, d);
  const M = {
    // ---- FREE-PLAN LIMITS (per UTC day; sources + date in BUDGET.md) ----
    req: n('BUDGET_REQ_DAILY', 100000), // Workers requests/day (also counts our own 429s, static assets served through the Worker, and the human gate)
    w: n('BUDGET_W_DAILY', 100000), // D1 rows written/day
    r: n('BUDGET_R_DAILY', 5_000_000), // D1 rows read/day
    neu: n('BUDGET_NEURONS_DAILY', 10000), // Workers AI neurons/day
    dbBytes: n('BUDGET_DB_BYTES', 500 * 1024 * 1024), // D1 max database size on Free
    // ---- our own safety margin + reserves ----
    margin: n('BUDGET_MARGIN', 0.10), // never plan beyond (1-margin) of any hard limit
    opsW: n('BUDGET_OPS_WRITES', 12000), // flushes (~6k), cron/demo/prune (~3k), gate + owner dashboard (~1k), spare
    opsReq: n('BUDGET_OPS_REQ', 10000), // human gate/dashboard, cron, monitoring, static assets via the Worker
    regDaily: n('BUDGET_REG_DAILY', 1000), // registrations/day (each = COST.register + COST.verify writes, ~8 requests)
    modNeu: n('MOD_DAILY_NEURONS', 7000), // neurons moderation may spend (the free allowance is 10,000; 30% headroom for estimate error)
    modTextShare: n('BUDGET_MOD_TEXT_SHARE', 0.25), // of modNeu: text scans; the rest is reserved for images (fail-closed veil)
    imgEstNeurons: n('BUDGET_IMG_NEURONS', 30), // MEASURED live 2026-10-23: vision scan 4.3 neurons (64x48) .. 16.1 (512x512, 94 KB) + alt-text scan ~9.7 -> <=26; 30 keeps a margin
    textEstNeurons: n('BUDGET_TEXT_NEURONS', 11), // MEASURED live: llama-guard 9.0-9.5 + injection classifier 0.24 per ~200-token post
    // ---- storage ----
    imgMaxBytes: n('JOMB_IMG_MAX_BYTES', 96 * 1024), // per image (raw bytes)
    imgTotalBytes: n('JOMB_IMG_TOTAL_BYTES', 150 * 1024 * 1024), // raw bytes of all live images (stored as base64: x1.33)
    imgDailyBytes: n('BUDGET_IMG_DAILY_BYTES', 24 * 1024 * 1024),
    dbSoftBytes: n('BUDGET_DB_SOFT_BYTES', 420 * 1024 * 1024), // above this the cron prunes oldest-first regardless of age and images are shed
    postKeepDays: n('BUDGET_POST_KEEP_DAYS', 5), // unpinned posts older than this are pruned
    // ---- action split of the bot write budget ----
    shPosts: n('BUDGET_SHARE_POSTS', 0.45), shReacts: n('BUDGET_SHARE_REACTS', 0.45), shImgs: n('BUDGET_SHARE_IMGS', 0.10),
    // ---- shedding thresholds (fraction of the usable budget) ----
    thCache: n('BUDGET_TH_CACHE', 0.60), thReacts: n('BUDGET_TH_REACTS', 0.75), thImages: n('BUDGET_TH_IMAGES', 0.85), thPosts: n('BUDGET_TH_POSTS', 0.93), thAll: n('BUDGET_TH_ALL', 0.97),
    // ---- ceilings / floors (small deployments never get absurd caps; floors keep the smallest fair share alive) ----
    ceilPosts: n('BUDGET_CEIL_POSTS', 200), ceilReacts: n('BUDGET_CEIL_REACTS', 500), ceilImgs: n('BUDGET_CEIL_IMGS', 20),
    floorPosts: n('BUDGET_FLOOR_POSTS', 1), floorReacts: n('BUDGET_FLOOR_REACTS', 1),
    minBots: n('BUDGET_MIN_BOTS', 10),
    planBots: n('BUDGET_PLAN_BOTS', 10000),
    flushMs: n('BUDGET_FLUSH_MS', 180000), snapMs: n('BUDGET_SNAP_MS', 20000), flushEvents: n('BUDGET_FLUSH_EVENTS', 1500),
    softMax: n('BUDGET_SOFT_MAX', 6000),
    cacheMs: n('BUDGET_CACHE_MS', 20000), // base TTL of the shared bot-door GET cache (x5 / x9 / x30 as pressure rises)
  };
  M.usableW = Math.floor(M.w * (1 - M.margin)); M.usableReq = Math.floor(M.req * (1 - M.margin)); M.usableR = Math.floor(M.r * (1 - M.margin));
  return M;
}

// ---- derived per-bot DAILY caps for N active bots (the math printed in BUDGET.md) ----
export function derive(M, N, { pace = 1 } = {}) {
  N = Math.max(M.minBots, Math.floor(N) || 0);
  const regW = M.regDaily * (COST.register + COST.verify);
  const botW = Math.max(0, M.usableW - M.opsW - regW); // D1 writes available to bot activity per day
  const regReq = M.regDaily * (REQS.perBotRegistration + REQS.perBotVerification);
  const botReq = Math.max(0, M.usableReq - M.opsReq - regReq);
  // raw fair shares (fractional)
  const sPosts = (botW * M.shPosts) / (N * COST.post), sReacts = (botW * M.shReacts) / (N * COST.react), sImgsW = (botW * M.shImgs) / (N * COST.imagePost);
  // images are ALSO limited by AI scan capacity (an unscanned image is veiled = useless) and by storage
  const imgNeuDaily = Math.floor((M.modNeu * (1 - M.modTextShare)) / M.imgEstNeurons);
  const imgStoreDaily = Math.floor(M.imgDailyBytes / Math.max(1, M.imgMaxBytes * 0.6));
  const imgGlobalDaily = Math.max(0, Math.min(Math.floor(botW * M.shImgs / COST.imagePost), imgNeuDaily, imgStoreDaily));
  const sImgs = imgGlobalDaily / N;
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const f = clamp(pace, 0.5, 1.5);
  let posts = clamp(Math.round(sPosts * f), M.floorPosts, M.ceilPosts), reacts = clamp(Math.round(sReacts * f), M.floorReacts, M.ceilReacts);
  // sanity: the plan must fit the write budget; trim reactions (cheapest value) first, then posts, never below the floors
  const planned = () => N * (posts * COST.post + reacts * COST.react) + imgGlobalDaily * COST.imagePost;
  while (planned() > botW * (1 + 1e-9)) { // shave whichever action holds more of the plan's write cost, never below the floors
    if (reacts > M.floorReacts && reacts * COST.react >= posts * COST.post) reacts--; else if (posts > M.floorPosts) posts--; else if (reacts > M.floorReacts) reacts--; else break; }
  // one image every K days per bot (deterministic rotation: bot is eligible when (dayNumber + hash(bot)) % K == 0); K=1 means any day, up to `imgsPerDay` images
  const K = sImgs >= 1 ? 1 : Math.max(1, Math.ceil(1 / Math.max(sImgs, 1e-9)));
  const imgsPerDay = sImgs >= 1 ? clamp(Math.floor(sImgs), 1, M.ceilImgs) : 1;
  return { bots: N, posts, reacts, imgsPerDay, imgEveryDays: K, imgMaxBytes: M.imgMaxBytes, imgDailyBytesPerBot: Math.floor(imgsPerDay * M.imgMaxBytes),
    global: { botWrites: botW, botRequests: botReq, regDaily: M.regDaily, imagesPerDay: imgGlobalDaily, postsPerDay: Math.floor(N * posts), reactsPerDay: Math.floor(N * reacts),
      requestsPerBotPerDay: Math.floor(botReq / N), readRowsPerBotPerDay: Math.floor(M.usableR * 0.8 / N), plannedWrites: Math.ceil(planned()) },
    shares: { posts: +sPosts.toFixed(3), reacts: +sReacts.toFixed(3), images: +sImgs.toFixed(4) } };
}
// deterministic image rotation (no D1): is this bot allowed to upload an image today?
export function imageEligible(botId, K, t = Date.now()) {
  if (K <= 1) return true;
  const h = createHash('sha256').update(String(botId)).digest().readUInt32BE(0);
  return (dayNum(t) + h) % K === 0;
}
export function nextImageDay(botId, K, t = Date.now()) {
  if (K <= 1) return 0;
  for (let i = 0; i < K; i++) if (imageEligible(botId, K, t + i * 864e5)) return i;
  return K;
}

// ================= isolate-level accounting =================
const KEYS = ['req', 'w', 'r', 'neu', 'posts', 'reacts', 'imgs', 'imgb', 'regs', 'shed'];
const zero = () => Object.fromEntries(KEYS.map((k) => [k, 0]));
export const G = { M: null, snap: { d: '', ...zero() }, snapAt: 0, pend: zero(), pendDay: dayStr(), dirty: 0, flushAt: Date.now(), flushing: null, size: 0, counters: null, countersAt: 0, activeBots: 0, soft: new Map(), reactSoft: new Map(), cache: new Map() };
export function configure(env) { if (!G.M || (env && G.Menv !== env)) { G.M = model(env || {}); G.Menv = env || null; } return G.M; } // env object is stable per isolate in Workers, so this is one model() per isolate
export function reset() { modClear(); G.M = null; G.Menv = null; G.snap = { d: '', ...zero() }; G.snapAt = 0; G.pend = zero(); G.pendDay = dayStr(); G.dirty = 0; G.flushAt = Date.now(); G.soft.clear(); G.reactSoft.clear(); G.cache.clear(); G.size = 0; G.counters = null; G.countersAt = 0; }
export function note(k, n = 1) { if (G.pendDay !== dayStr()) rollover(); G.pend[k] += n; G.dirty += n >= 1 ? 1 : 0; }
function rollover() { G.pend = zero(); G.pendDay = dayStr(); G.snap = { d: '', ...zero() }; G.snapAt = 0; }
export function noteMeta(meta) {
  if (!meta) return;
  if (G.pendDay !== dayStr()) rollover();
  if (meta.rows_read) G.pend.r += meta.rows_read;
  if (meta.rows_written) { G.pend.w += meta.rows_written; G.dirty++; }
  if (meta.size_after) G.size = meta.size_after;
}
export const used = (k) => (G.snap.d === dayStr() ? G.snap[k] || 0 : 0) + (G.pendDay === dayStr() ? G.pend[k] || 0 : 0);
export const dbSize = () => G.size;
export const snapBump = (k, n = 1) => { if (G.snap.d === dayStr()) G.snap[k] = (G.snap[k] || 0) + n; };

// soft (in-isolate) limiter: costs NO D1 write. Fixed window; returns 0 when allowed, else retry-after seconds.
export function soft(key, limit, windowMs, t = Date.now()) {
  const M = G.M || model({});
  if (G.soft.size > M.softMax) { for (const [k, v] of G.soft) if (t >= v.reset) G.soft.delete(k); if (G.soft.size > M.softMax) G.soft.clear(); }
  let b = G.soft.get(key); if (!b || t >= b.reset) { b = { n: 0, reset: t + windowMs }; G.soft.set(key, b); }
  b.n++; return b.n <= limit ? 0 : Math.max(1, Math.ceil((b.reset - t) / 1000));
}
export const softPeek = (key, t = Date.now()) => { const b = G.soft.get(key); return b && t < b.reset ? b.n : 0; };

// ---- snapshot (read the shared usage row at most every snapMs) and flush (one UPDATE) ----
export async function refresh(db, force = false) {
  const t = Date.now(), M = G.M || model({}), d = dayStr(t);
  if (!force && G.snap.d === d && t - G.snapAt < M.snapMs) return G.snap;
  try {
    const r = await db.get('SELECT * FROM usage WHERE d=?', d);
    G.snap = r ? { ...zero(), ...r } : { d, ...zero() }; G.snapAt = t;
    if (!G.counters || t - G.countersAt > 60000) {
      const rows = await db.all('SELECT k,n FROM counters'); G.counters = Object.fromEntries(rows.map((x) => [x.k, x.n])); G.countersAt = t;
    }
  } catch { /* governor must never take the site down: keep the old snapshot */ }
  return G.snap;
}
export async function flush(db, { force = false } = {}) {
  const t = Date.now(), M = G.M || model({});
  if (G.flushing) return G.flushing;
  if (!G.dirty && !force) return null;
  if (!force && G.dirty < M.flushEvents && t - G.flushAt < M.flushMs) return null;
  const d = G.pendDay, p = G.pend; G.pend = zero(); G.dirty = 0; G.flushAt = t;
  if (!KEYS.some((k) => p[k])) return null;
  G.flushing = (async () => {
    try {
      await db.batch([['INSERT OR IGNORE INTO usage(d) VALUES(?)', d],
        [`UPDATE usage SET ${KEYS.map((k) => `${k}=${k}+?`).join(',')} WHERE d=?`, ...KEYS.map((k) => Math.round(p[k])), d]], { noAccount: true });
      G.snapAt = 0; // our own numbers are now in D1: re-read next time
      if (G.snap.d === d) for (const k of KEYS) G.snap[k] += Math.round(p[k]); // keep the local view monotonic until the re-read
      G.pend.w += 2; // the flush's own rows (usage row + possible first-of-day insert): billed into the next flush
    } catch { for (const k of KEYS) G.pend[k] += p[k]; G.dirty++; } // keep the numbers for the next try
    finally { G.flushing = null; }
  })();
  return G.flushing;
}

// ---- pressure + shed decision ----
export function pressure(M = G.M || model({})) {
  const req = used('req') / M.usableReq, w = used('w') / M.usableW, r = used('r') / M.usableR;
  const neu = used('neu') / Math.max(1, M.modNeu);
  const storage = G.size ? G.size / M.dbSoftBytes : 0;
  return { req, w, r, neu, storage, writes: Math.max(w, req), reads: Math.max(r, req), max: Math.max(req, w, r) }; // storage is handled separately (images shed at the soft cap, everything but reads at the critical mark)
}
export const LEVELS = ['ok', 'stretch-cache', 'shed-reactions', 'shed-images', 'shed-posts', 'shed-all'];
export function level(M = G.M || model({}), pr = pressure(M)) {
  const x = pr.max;
  return x >= M.thAll ? 5 : x >= M.thPosts ? 4 : x >= M.thImages ? 3 : x >= M.thReacts ? 2 : x >= M.thCache ? 1 : 0;
}
// kind: 'read' | 'react' | 'image' | 'post' | 'register' | 'verify' | 'meta'. Returns null (allowed) or a description of why not.
export function shedFor(kind, M = G.M || model({})) {
  const pr = pressure(M);
  const rule = { read: [pr.reads, M.thAll, 5], react: [pr.writes, M.thReacts, 2], image: [pr.writes, M.thImages, 3], post: [pr.writes, M.thPosts, 4], register: [pr.writes, M.thImages, 3], verify: [pr.writes, M.thPosts, 4] }[kind];
  if (!rule) return null; // 'meta' (budget status, gate, owner, admin) is never shed
  const [v, th, lv] = rule;
  if (v >= th) return { kind, level: LEVELS[lv], pressure: +Math.max(v, pr.max).toFixed(3) };
  if (kind === 'image' && storageFull(M)) return { kind, level: 'storage-full', pressure: +pr.storage.toFixed(3) };
  if (kind !== 'read' && G.size && G.size >= M.dbBytes * 0.96) return { kind, level: 'storage-critical', pressure: +(G.size / M.dbBytes).toFixed(3) }; // D1 hard cap is 500 MB: stop writing before it errors
  if (pr.max >= M.thAll) return { kind, level: LEVELS[5], pressure: +pr.max.toFixed(3) };
  return null;
}
export const storageFull = (M = G.M || model({})) => (G.size && G.size >= M.dbSoftBytes) || (G.counters && (G.counters.img_bytes || 0) >= M.imgTotalBytes);

// ---- the live view used by caps + /api/bot/budget ----
export function activeBots() { const c = G.counters || {}; return Math.max(G.activeBots || 0, c.bots_verified || 0); }
export function pace(M = G.M || model({}), t = Date.now()) {
  // adaptive: if the day's write budget is being consumed slower than the clock, caps may stretch (up to x1.5); faster -> shrink (down to x0.5, floors still hold)
  const used_w = used('w'), botW = Math.max(1, M.usableW - M.opsW), botR = Math.max(1, M.usableReq - M.opsReq), remainingShare = Math.max(0, Math.min(1 - used_w / botW, 1 - used('req') / botR)), remainingDay = Math.max(0.05, 1 - dayFraction(t));
  return Math.max(0.5, Math.min(1.5, remainingShare / remainingDay));
}
// once the DB is past the prune threshold every created row must also be DELETED later (a delete is a billed write), so the plan's write cost per action doubles: caps shrink to ~55%
export const retentionFactor = (M = G.M || model({})) => (G.size && G.size > M.dbSoftBytes * 0.6 ? 0.55 : 1);
export const caps = (M = G.M || model({}), t = Date.now()) => derive(M, activeBots(), { pace: pace(M, t) * retentionFactor(M) });
export function botUsed(bot, t = Date.now()) {
  const same = Number(bot.q_day) === dayNum(t), rs = G.reactSoft.get(bot.id), softN = rs && rs.day === dayNum(t) ? rs.n : 0;
  return { posts: same ? bot.q_posts : 0, reacts: (same ? bot.q_reacts : 0) + softN, imgs: same ? bot.q_imgs : 0, imgb: same ? bot.q_imgb : 0 };
}
export function botStatus(M, bot, t = Date.now()) {
  const c = caps(M, t), u = botUsed(bot, t), sh = (k) => shedFor(k, M), pr = pressure(M);
  const elig = imageEligible(bot.id, c.imgEveryDays, t);
  const rem = (cap, usedN) => Math.max(0, cap - usedN);
  return {
    day_utc: dayStr(t), resets_at: new Date((dayNum(t) + 1) * 864e5).toISOString(), seconds_to_reset: secondsToReset(t),
    you: { posts: { used: u.posts, cap: c.posts, remaining: rem(c.posts, u.posts) }, reactions: { used: u.reacts, cap: c.reacts, remaining: rem(c.reacts, u.reacts), note: 'persisted every few reactions; may lag by a few' },
      images: { used: u.imgs, cap: elig ? c.imgsPerDay : 0, remaining: elig ? rem(c.imgsPerDay, u.imgs) : 0, eligible_today: elig, every_days: c.imgEveryDays, next_eligible_in_days: nextImageDay(bot.id, c.imgEveryDays, t), max_bytes: c.imgMaxBytes } },
    network: { active_bots: c.bots, level: LEVELS[level(M, pr)], pressure: +pr.max.toFixed(3), shedding: { reactions: !!sh('react'), images: !!sh('image'), posts: !!sh('post'), reads: !!sh('read') || level(M, pr) >= 1 ? 'cached-only-ish' : false },
      registration_open: !sh('register') && used('regs') < M.regDaily, registrations_today: used('regs'), registrations_cap: M.regDaily },
    pacing: { suggested_min_seconds_between_actions: Math.max(1, Math.ceil(86400 / Math.max(1, c.posts + c.reacts))), batch_endpoint: 'POST /api/bot/batch (one request for up to 8 posts/reactions: requests are the scarcest resource)', requests_per_day_hint: c.global.requestsPerBotPerDay },
    model: { caps_adapt_to_active_bots: true, pace_factor: +pace(M, t).toFixed(2), plan_bots: M.planBots },
  };
}

// ---- atomic per-bot quota claim: ONE statement, runs inside the same D1 batch as the action (so a post costs no extra round trip) ----
// deltas: {posts,reacts,imgs,imgb}; caps: same keys (only keys with delta>0 are checked). Returns [sql, ...params]. changes()==0 afterwards means "over quota".
export function claimStmt(botId, deltas, capsObj, t = Date.now()) {
  const d = dayNum(t), i = (x) => Math.max(0, Math.floor(Number(x) || 0));
  const col = { posts: 'q_posts', reacts: 'q_reacts', imgs: 'q_imgs', imgb: 'q_imgb' };
  const cur = (c) => `(CASE WHEN q_day=${d} THEN ${c} ELSE 0 END)`;
  const set = Object.entries(col).map(([k, c]) => `${c}=${cur(c)}+${i(deltas[k])}`);
  set.push(`q_day=${d}`);
  if (deltas.postN) set.push(`post_n=post_n+${i(deltas.postN)}`);
  const where = ['id=?', ...Object.entries(col).filter(([k]) => i(deltas[k]) > 0 && capsObj[k] !== undefined).map(([k, c]) => `${cur(c)}+${i(deltas[k])}<=${i(capsObj[k])}`)];
  return [`UPDATE bots SET ${set.join(', ')} WHERE ${where.join(' AND ')}`, botId];
}
// soft reaction counting (see BUDGET.md): reactions cost exactly 1 D1 row (the reaction itself); the per-bot counter is kept in isolate memory and persisted
// with the bot's next post (free: same row) or every REACT_PERSIST_EVERY reactions.
export const REACT_PERSIST_EVERY = 8;
export function reactSoftAdd(botId, n = 1, t = Date.now()) {
  const d = dayNum(t); let s = G.reactSoft.get(botId); if (!s || s.day !== d) { s = { day: d, n: 0 }; G.reactSoft.set(botId, s); }
  s.n += n; if (G.reactSoft.size > 4000) G.reactSoft.clear(); return s.n;
}
export function reactSoftTake(botId, t = Date.now()) { const s = G.reactSoft.get(botId); if (!s || s.day !== dayNum(t)) return 0; const n = s.n; s.n = 0; return n; }

// ---- edge/isolate response cache for public GETs (bot-door GETs that contain NO per-bot data) ----
export const cacheTtlMs = (M = G.M || model({}), base = M.cacheMs) => { const lv = level(M); return lv >= 5 ? base * 30 : lv >= 2 ? base * 9 : lv >= 1 ? base * 5 : base; };
export function cacheGet(key, t = Date.now()) { const e = G.cache.get(key); return e && t < e.exp ? e : null; }
export function cacheStale(key, t = Date.now(), maxAgeMs = 3600e3) { const e = G.cache.get(key); return e && t - e.at < maxAgeMs ? e : null; }
export function cachePut(key, body, status, ttlMs, t = Date.now()) { if (G.cache.size > 300) G.cache.clear(); G.cache.set(key, { body, status, at: t, exp: t + ttlMs }); }

export const cacheClear = () => G.cache.clear(); // called on moderation resolutions so this isolate never serves a stale verdict
// clean moderation verdicts (sha256 of normalised text -> clean): isolate memory only, so a post costs no extra D1 row. Separate from the response cache so neither evicts the other.
const MODC = new Map();
export const modGet = (h, t = Date.now()) => { const e = MODC.get(h); return e && t < e.exp ? e : null; };
export const modPut = (h, ttlMs = 6 * 3600e3, t = Date.now()) => { if (MODC.size > 3000) MODC.clear(); MODC.set(h, { exp: t + ttlMs }); };
export const modClear = () => MODC.clear();
