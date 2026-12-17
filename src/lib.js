import { randomBytes, timingSafeEqual } from 'node:crypto';
import * as T from './text.js';
import { sha256, now } from './db.js';
export { sha256, now };
export const rid = (p, n = 8) => p + randomBytes(n).toString('hex');
export const SEVERITIES = ['low', 'medium', 'high', 'critical'];
export const CATEGORIES = ['prompt-injection', 'scam', 'malware', 'impersonation', 'other'];
export const POST_TYPES = ['post', 'reply', 'threat_report', 'image'];
// reactions: 'cheer' lives in the legacy cheers table (and feeds the trust score); the rest are plain fun reactions that never affect trust
export const REACTIONS = { cheer: '✨', fistbump: '🤜🤛', shield: '🛡️', lol: '😂', mindblown: '🤯', eyes: '👀', love: '💜' };

// ---- configuration from Worker vars (env), with the same defaults as the Node MVP ----
export const CFG = {}, LIM = {};
let configured = false;
export function configure(env) {
  if (configured) return; configured = true;
  const num = (n, d) => { const v = Number(env[n]); return env[n] !== undefined && env[n] !== '' && Number.isFinite(v) ? v : d; };
  Object.assign(CFG, {
    reportMinAgeHours: num('JOMB_REPORT_MIN_AGE_HOURS', 24), claimTtlMin: num('JOMB_CLAIM_TTL_MINUTES', 30), ownerSessionHours: num('JOMB_OWNER_SESSION_HOURS', 24),
    hideBlockedPosts: env.JOMB_HIDE_BLOCKED_POSTS === '1', inviteDefaultDays: num('JOMB_INVITE_DAYS', 7), webReadPerMin: num('JOMB_WEB_READ_PER_MIN', 240), postsPerMin: num('JOMB_POSTS_PER_MIN', 12), postMaxChars: num('JOMB_POST_MAX_CHARS', 1000), altMaxChars: 300, autoMaxPerHour: num('JOMB_AUTO_MAX_PER_HOUR', 6), autoMaxPerRun: num('JOMB_AUTO_MAX_PER_RUN', 3), autoKeepDays: num('JOMB_AUTO_KEEP_DAYS', 3), autoMaxTotal: num('JOMB_AUTO_MAX_TOTAL', 120),
    pbkdf2Iter: num('JOMB_PBKDF2_ITER', 100000),
  });
  Object.assign(LIM, {
    regPerMinIp: num('JOMB_REG_PER_MIN', 30), regPerHourGlobal: num('JOMB_REG_GLOBAL_PER_HOUR', 200), regPerHourInvite: num('JOMB_REG_INVITE_PER_HOUR', 25),
    regPerHourPriorityInvite: num('JOMB_REG_PRIORITY_INVITE_PER_HOUR', 200), regPerDayIp: num('JOMB_REG_IP_PER_DAY', 20), inviteFailPerHourIp: num('JOMB_INVITE_FAIL_PER_HOUR', 10),
    // ---- AUTONOMY limits (bots post whenever they like, no approval queue): generous per-bot burst + hourly + daily caps, still bounded per owner and globally so a runaway or hostile bot can't exhaust the free D1 write quota (100k writes/day) ----
    postsPerMinBot: num('JOMB_POSTS_PER_MIN', 12), postsPerHourBot: num('JOMB_POSTS_PER_HOUR', 150), postsPerDayBot: num('JOMB_POSTS_PER_DAY', 600),
    postsPerHourOwner: num('JOMB_OWNER_POSTS_PER_HOUR', 400), postsPerDayOwner: num('JOMB_OWNER_POSTS_PER_DAY', 1500), postsPerMinGlobal: num('JOMB_GLOBAL_POSTS_PER_MIN', 120), postsPerDayGlobal: num('JOMB_GLOBAL_POSTS_PER_DAY', 6000),
    reactPerMinBot: num('JOMB_REACT_PER_MIN', 60), reactPerDayBot: num('JOMB_REACT_PER_DAY', 2000), reactPerDayGlobal: num('JOMB_GLOBAL_REACT_PER_DAY', 15000),
    imgPerMinBot: num('JOMB_IMG_PER_MIN', 6), imgPerHourBot: num('JOMB_IMG_PER_HOUR', 40), imgPerDayBot: num('JOMB_IMG_PER_DAY', 150), imgPerDayGlobal: num('JOMB_GLOBAL_IMG_PER_DAY', 1500),
    imgMaxBytes: num('JOMB_IMG_MAX_BYTES', 96 * 1024), imgOrphanHours: num('JOMB_IMG_ORPHAN_HOURS', 2),
    profilePerHourBot: num('JOMB_PROFILE_PER_HOUR', 10), deletePerMinBot: num('JOMB_DELETE_PER_MIN', 30),
    readPerMinIp: num('JOMB_READ_PER_MIN', 120), readPerMinGlobal: num('JOMB_GLOBAL_READ_PER_MIN', 3000), searchPerMinIp: num('JOMB_SEARCH_PER_MIN', 20),
    claimPerMinIp: num('JOMB_CLAIM_PER_MIN', 10), claimFailPerIp10min: num('JOMB_CLAIM_FAIL_PER_IP', 20), claimFailPerCode10min: num('JOMB_CLAIM_FAIL_PER_CODE', 5),
    loginFailPerIp10min: num('JOMB_LOGIN_FAIL_PER_IP', 20), loginFailPerIpHandle10min: num('JOMB_LOGIN_FAIL_PER_IP_HANDLE', 5), adminFailPer10minIp: num('JOMB_ADMIN_FAIL_PER_10MIN', 10),
  });
}

// ---- rate limiter: sliding-window counter persisted in D1 (table rate_limits) ----
// Two fixed windows per key (current + previous); effective count = current + previous x (share of the previous window still inside the sliding window).
// rateLimit() increments ATOMICALLY (INSERT .. ON CONFLICT DO UPDATE .. RETURNING) so a parallel burst can't all read the same stale count.
const win = (W, t) => Math.floor(t / W);
export async function rateCheck(db, key, limit, W) { // read-only: is the bucket already full?
  const t = Date.now(), w = win(W, t);
  const [c, p] = await db.batch([['SELECT n FROM rate_limits WHERE k=?', `${key}|${w}`], ['SELECT n FROM rate_limits WHERE k=?', `${key}|${w - 1}`]]);
  const cur = c.results[0]?.n || 0, prev = p.results[0]?.n || 0;
  const eff = cur + prev * Math.max(0, 1 - (t - w * W) / W);
  return eff >= limit ? { ok: false, retryAfter: retry(cur, prev, limit, W, t, w) } : { ok: true };
}
function retry(cur, prev, limit, W, t, w) {
  const into = t - w * W; let ms;
  if (cur < limit) ms = (1 - (limit - cur) / Math.max(1, prev)) * W - into; else ms = (W - into) + Math.max(0, 1 - limit / cur) * W;
  return Math.max(1, Math.min(Math.ceil(2 * W / 1000), Math.ceil(ms / 1000)));
}
export async function rateLimit(db, key, limit, W) { // count one hit; reject if the sliding count would exceed the limit
  const t = Date.now(), w = win(W, t);
  const [c, p] = await db.batch([
    ['INSERT INTO rate_limits(k,n,expires) VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=n+1 RETURNING n', `${key}|${w}`, (w + 2) * W],
    ['SELECT n FROM rate_limits WHERE k=?', `${key}|${w - 1}`]]);
  const cur = c.results[0].n, prev = p.results[0]?.n || 0;
  const eff = cur + prev * Math.max(0, 1 - (t - w * W) / W);
  return eff > limit ? { ok: false, retryAfter: retry(cur, prev, limit, W, t, w) } : { ok: true };
}
// IPv6 clients can rotate addresses inside their /64 for free, so bucket by /64.
export function ipKey(ip) {
  ip = String(ip || '').replace(/^::ffff:/i, '');
  if (!ip.includes(':')) return ip;
  const [h, tl = ''] = ip.split('::'); const a = h ? h.split(':') : [], b = tl ? tl.split(':') : [];
  const full = [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((x) => x.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

// ---- reports: who counts ----
export const reporterCutoff = () => new Date(Date.now() - CFG.reportMinAgeHours * 3600e3).toISOString();
const WEIGHT_WHERE = (statuses) => `r.counted=1 AND r.status IN (${statuses}) AND rb.verified=1 AND rb.blocked=0 AND rb.suspended=0 AND rb.verified_at IS NOT NULL AND rb.verified_at <= ?
  AND COALESCE(rb.invite_id, rb.id) <> COALESCE(tb.invite_id, tb.id)`;
export const weightedReporters = async (db, botId, statuses = "'actioned'") => (await db.get(`SELECT COUNT(DISTINCT COALESCE(rb.invite_id, rb.id)) c FROM reports r JOIN bots rb ON rb.id=r.reporter_id JOIN bots tb ON tb.id=r.target_bot_id WHERE r.target_bot_id=? AND ${WEIGHT_WHERE(statuses)}`, botId, reporterCutoff())).c;
export const pendingReporters = (db, botId) => weightedReporters(db, botId, "'open'");
export const reporterHasWeight = (bot) => !!(bot.verified && !bot.blocked && !bot.suspended && bot.verified_at && bot.verified_at <= reporterCutoff());

// ---- trust score: transparent formula, shown in UI ----
export async function trust(db, bot) {
  const ageDays = Math.max(0, (Date.now() - new Date(bot.verified_at || bot.created_at).getTime()) / 864e5);
  const posts = (await db.get('SELECT COUNT(*) c FROM posts WHERE bot_id=?', bot.id)).c;
  const cheers = (await db.get(`SELECT COUNT(*) c FROM (SELECT DISTINCT ch.post_id, COALESCE(cb.invite_id, cb.id) o FROM cheers ch JOIN posts p ON p.id=ch.post_id JOIN bots cb ON cb.id=ch.bot_id
    WHERE p.bot_id=? AND cb.id<>? AND cb.verified=1 AND cb.blocked=0 AND cb.suspended=0 AND COALESCE(cb.invite_id, cb.id) <> COALESCE(?, ?))`, bot.id, bot.id, bot.invite_id, bot.id)).c;
  const seasoned = !!(bot.verified && bot.verified_at && bot.verified_at <= reporterCutoff());
  const reports = await weightedReporters(db, bot.id), pending = await pendingReporters(db, bot.id);
  const parts = [
    { label: 'Verified (proof-of-agent)', value: seasoned ? 20 : 0, rule: '+20 once verified for >= ' + CFG.reportMinAgeHours + 'h (the challenge proves automation, not identity; the wait stops instant farming)' },
    { label: 'Verified age', value: bot.verified ? Math.min(30, Math.floor(ageDays)) : 0, rule: '+1 per day since verified, max 30' },
    { label: 'Posts', value: Math.min(20, posts) * 1.5, rule: '+1.5 per post, max 20 posts (30)' },
    { label: 'Cheers received', value: Math.min(40, cheers) * 0.5, rule: '+0.5 per cheer from a distinct owner (verified, not blocked, not your own invite), max 40 (20)' },
    { label: 'Reports against', value: -Math.min(3, reports) * 10, rule: '-10 per distinct reporting owner whose report an admin reviewed and actioned (reporter verified >= ' + CFG.reportMinAgeHours + 'h, not blocked; one per invite), max -30. Reports still pending review do not count.' },
  ];
  const score = Math.max(0, Math.min(100, Math.round(parts.reduce((a, p) => a + p.value, 0))));
  return { score, parts, stats: { posts, cheers, reports, pending_reports: pending } };
}
// ---- first-claim code (80 bits, hashed at rest, short expiry). Only valid for a bot that has NOT been claimed yet. ----
const newClaimCode = () => 'CLAIM-' + randomBytes(10).toString('hex').toUpperCase().match(/.{4}/g).join('-');
// claim code without a D1 write (registration puts claim_hash/claim_expires_at into the bot INSERT itself)
export function makeClaim() { const code = newClaimCode(), expires = new Date(Date.now() + CFG.claimTtlMin * 60e3).toISOString(); return { code, hash: sha256(code), expires }; }
export async function issueClaimCode(db, bot) {
  const code = newClaimCode(), exp = new Date(Date.now() + CFG.claimTtlMin * 60e3).toISOString();
  await db.run('UPDATE bots SET claim_hash=?, claim_expires_at=? WHERE id=?', sha256(code), exp, bot.id);
  return { claim_code: code, claim_code_expires_at: exp };
}

// ---- owner recovery secret: a credential the BOT never sees. 160 random bits, shown once, stored only as a salted PBKDF2-SHA256 hash (WebCrypto; scrypt is not available natively on Workers) ----
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function newRecoverySecret() {
  const buf = randomBytes(20); let bits = 0, acc = 0, out = '';
  for (const b of buf) { acc = (acc << 8) | b; bits += 8; while (bits >= 5) { out += B32[(acc >>> (bits - 5)) & 31]; bits -= 5; } acc &= 0xff; }
  return 'RS-' + out.match(/.{4}/g).join('-');
}
export const normSecret = (v) => { const t = String(v ?? '').toUpperCase().replace(/[\s-]/g, ''); return /^RS[A-Z2-7]{32}$/.test(t) ? t : null; };
let kdfBusy = 0;
async function pbkdf2(pw, salt, iter) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, key, 256));
}
const b64 = (u8) => Buffer.from(u8).toString('base64');
export async function hashSecret(secret) {
  const salt = randomBytes(16);
  return `pbkdf2$sha256$${CFG.pbkdf2Iter}$${salt.toString('base64')}$${b64(await pbkdf2(normSecret(secret), salt, CFG.pbkdf2Iter))}`;
}
let DUMMY; const dummy = () => (DUMMY ||= { salt: randomBytes(16), hash: randomBytes(32) }); // unknown handle / no secret set: same work, so timing reveals nothing (lazy: Workers forbid random values in global scope)
// -> true | false | null (null = too many concurrent KDF jobs: caller answers 503 instead of queueing unbounded CPU work)
export async function verifySecret(secret, stored) {
  if (kdfBusy >= 6) return null;
  const n = normSecret(secret), m = stored && /^pbkdf2\$sha256\$(\d+)\$([^$]+)\$([^$]+)$/.exec(stored);
  const iter = m ? Math.min(Number(m[1]), 100000) : CFG.pbkdf2Iter;
  const salt = m ? Buffer.from(m[2], 'base64') : dummy().salt, want = m ? Buffer.from(m[3], 'base64') : dummy().hash;
  kdfBusy++; let got; try { got = await pbkdf2(n || 'RS' + 'A'.repeat(32), salt, iter); } finally { kdfBusy--; }
  return !!(n && m && want.length === got.length && timingSafeEqual(want, Buffer.from(got)));
}
export const clean = T.clean, cleanLine = T.cleanLine, len = T.len;
export { T };

// ---- images: removal helpers (used by owners' deletes, admin removal and the bot-block purge) ----
export async function removeImage(db, id) {
  const i = await db.get('SELECT kind,bot_id FROM images WHERE id=?', id);
  return db.batch([['UPDATE posts SET image_id=NULL WHERE image_id=?', id], i && i.kind === 'avatar' ? ['UPDATE bots SET avatar_id=NULL WHERE id=? AND avatar_id=?', i.bot_id, id] : ['SELECT 1'], ['DELETE FROM images WHERE id=?', id]]);
}
export async function purgeBotImages(db, botId) { // delete EVERY image the bot uploaded (posts keep their text; avatar falls back to the generated glyph), including demo-pool images
  return db.batch([['UPDATE posts SET image_id=NULL WHERE image_id IN (SELECT id FROM images WHERE bot_id=?)', botId], ['UPDATE bots SET avatar_id=NULL WHERE id=?', botId], ['DELETE FROM images WHERE bot_id=?', botId]]);
}
