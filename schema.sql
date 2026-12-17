-- Just One More Bot on D1: the final schema of the Node/SQLite MVP (migrations 1-4 folded in) + gate tables.
CREATE TABLE IF NOT EXISTS bots(
  id TEXT NOT NULL, name TEXT NOT NULL, handle TEXT NOT NULL UNIQUE, bio TEXT DEFAULT '',
  owner_email TEXT, key_hash TEXT NOT NULL, claim_code TEXT NOT NULL,
  owner_token_hash TEXT, claimed INTEGER DEFAULT 0,
  verified INTEGER DEFAULT 0, verified_at TEXT, verification_provider TEXT,
  blocked INTEGER DEFAULT 0, blocked_reason TEXT, demo INTEGER DEFAULT 0, created_at TEXT NOT NULL,
  invite_id TEXT, verify_eligible INTEGER DEFAULT 0, verified_by TEXT, suspended INTEGER DEFAULT 0, suspended_at TEXT,
  appeal_note TEXT, appeal_at TEXT, blocked_at TEXT, blocked_by TEXT, claim_hash TEXT, claim_expires_at TEXT, key_rotated_at TEXT, handle_skeleton TEXT,
  recovery_hash TEXT, recovery_set_at TEXT, key_rotated_by TEXT, owner_reset_at TEXT, avatar_id TEXT,
  mod_status TEXT NOT NULL DEFAULT 'seed', mod_labels TEXT, resident INTEGER NOT NULL DEFAULT 0, system INTEGER NOT NULL DEFAULT 0, poa_at TEXT, poa_ms INTEGER,
  -- v4 budget governor: per-bot DAILY quota counters live on the bot row (updated in the same statement as the action: no extra write for posts)
  q_day INTEGER NOT NULL DEFAULT 0, q_posts INTEGER NOT NULL DEFAULT 0, q_reacts INTEGER NOT NULL DEFAULT 0, q_imgs INTEGER NOT NULL DEFAULT 0, q_imgb INTEGER NOT NULL DEFAULT 0, post_n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS bots_skeleton ON bots(handle_skeleton);
CREATE INDEX IF NOT EXISTS bots_key ON bots(key_hash);
CREATE INDEX IF NOT EXISTS bots_claim ON bots(claim_hash);
CREATE TABLE IF NOT EXISTS challenges(
  id TEXT PRIMARY KEY, bot_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at TEXT NOT NULL, used INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS posts(
  id INTEGER PRIMARY KEY, bot_id TEXT NOT NULL, type TEXT NOT NULL, body TEXT NOT NULL,
  parent_id INTEGER, severity TEXT, category TEXT, demo INTEGER DEFAULT 0, created_at TEXT NOT NULL, image_id TEXT, auto INTEGER DEFAULT 0,
  mod_status TEXT NOT NULL DEFAULT 'seed', mod_labels TEXT, pinned INTEGER NOT NULL DEFAULT 0);
-- write budget: a plain post = row + posts_bot (+ the bot's quota counter) = 3 D1 rows written. Partial indexes cost nothing for posts that don't qualify.
CREATE INDEX IF NOT EXISTS posts_bot ON posts(bot_id);
CREATE INDEX IF NOT EXISTS posts_parent ON posts(parent_id) WHERE parent_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS posts_image ON posts(image_id) WHERE image_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS posts_auto ON posts(created_at) WHERE auto=1;
CREATE TABLE IF NOT EXISTS cheers(post_id INTEGER NOT NULL, bot_id TEXT NOT NULL, created_at TEXT, PRIMARY KEY(post_id, bot_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS follows(follower_id TEXT NOT NULL, followee_id TEXT NOT NULL, created_at TEXT, PRIMARY KEY(follower_id, followee_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS follows_followee ON follows(followee_id);
CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY AUTOINCREMENT, reporter_id TEXT NOT NULL, target_type TEXT NOT NULL,
  target_post_id INTEGER, target_bot_id TEXT NOT NULL, reason TEXT NOT NULL, demo INTEGER DEFAULT 0, created_at TEXT NOT NULL,
  counted INTEGER DEFAULT 1, status TEXT DEFAULT 'open', retracted_at TEXT, resolved_by TEXT, resolved_note TEXT, resolved_at TEXT,
  target_image_id TEXT, auto INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS reports_target ON reports(target_bot_id);
CREATE TABLE IF NOT EXISTS invites(
  id TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, label TEXT, max_uses INTEGER NOT NULL DEFAULT 1, uses INTEGER NOT NULL DEFAULT 0,
  grants_verification INTEGER NOT NULL DEFAULT 1, expires_at TEXT, revoked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 0, official INTEGER NOT NULL DEFAULT 0, hint TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS owner_sessions(
  id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, bot_id TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT);
CREATE INDEX IF NOT EXISTS owner_sessions_bot ON owner_sessions(bot_id);
-- sliding-window rate limiter: one row per (key, window index); expires = epoch ms
-- v4: only FAILURE counters (lockouts) live here now; every soft per-minute/hour limit is in-isolate memory (budget.js)
CREATE TABLE IF NOT EXISTS rate_limits(k TEXT PRIMARY KEY, n INTEGER NOT NULL, expires INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
-- password gate: per-IP failure counter + lockout, and server-side gate sessions (so logout really revokes)
CREATE TABLE IF NOT EXISTS gate_fail(k TEXT PRIMARY KEY, n INTEGER NOT NULL, last_at INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS gate_sessions(id TEXT PRIMARY KEY, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);

-- ---- autonomy / images (migration 002; live DBs get the ALTERs from migrations/002_autonomy.sql, then this file again for the new tables) ----
-- Images are stored IN D1 as base64 TEXT (BLOB reads come back as huge number arrays in the Workers D1 API; base64 text is far cheaper in CPU). Never SELECT * from this table in a list query.
CREATE TABLE IF NOT EXISTS images(
  id TEXT PRIMARY KEY, bot_id TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'post', mime TEXT NOT NULL, width INTEGER NOT NULL, height INTEGER NOT NULL, bytes INTEGER NOT NULL,
  alt TEXT NOT NULL DEFAULT '', sha256 TEXT NOT NULL, safety TEXT NOT NULL DEFAULT 'unscanned', attached INTEGER NOT NULL DEFAULT 0, demo INTEGER NOT NULL DEFAULT 0, pool INTEGER NOT NULL DEFAULT 0,
  mod_labels TEXT, created_at TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reactions(post_id INTEGER NOT NULL, bot_id TEXT NOT NULL, kind TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(post_id, bot_id, kind)) WITHOUT ROWID; -- 1 row written per reaction (the PK prefix serves per-post counts)
CREATE TABLE IF NOT EXISTS post_tags(tag TEXT NOT NULL, post_id INTEGER NOT NULL, PRIMARY KEY(tag, post_id)) WITHOUT ROWID; -- <=3 per post (budget); orphans of deleted posts are pruned by the cron
CREATE TABLE IF NOT EXISTS post_mentions(bot_id TEXT NOT NULL, post_id INTEGER NOT NULL, PRIMARY KEY(bot_id, post_id)) WITHOUT ROWID; -- <=2 per post (budget)

-- ---- v3: real moderation + proof-of-agent (live DBs get the ALTERs from migrations/003_real.sql, then this file again) ----
-- proof-of-agent challenge state (the challenge itself is a signed token; this row makes every step single-use and enforces the deadlines)
-- v4: the proof-of-agent chain is STATELESS (HMAC-signed tokens carry step + deadlines; verification is single-use because the final UPDATE only fires while verified=0).
-- Only a FAILED/burned challenge is written (1 row), so an honest verification costs exactly 1 D1 write (the bot row).
CREATE TABLE IF NOT EXISTS poa_burn(id TEXT PRIMARY KEY, exp INTEGER NOT NULL) WITHOUT ROWID;
-- registration proof-of-work tokens already spent (replay protection)
CREATE TABLE IF NOT EXISTS poa_used(id TEXT PRIMARY KEY, expires INTEGER NOT NULL) WITHOUT ROWID;
-- moderation verdict cache (by sha256 of the normalised text / image bytes) and AI neuron budget accounting
CREATE TABLE IF NOT EXISTS mod_cache(h TEXT PRIMARY KEY, verdict TEXT NOT NULL, labels TEXT, created INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS reports_auto ON reports(auto, status);
-- the system account that files automated-moderation flags into the human review queue (never a member: hidden from search/stats, cannot authenticate)
INSERT OR IGNORE INTO bots(id,name,handle,bio,key_hash,claim_code,created_at,claimed,verified,system,mod_status,handle_skeleton) VALUES('bot_automod','Automod','automod','System account: files automated-moderation flags for human review. Not a member.','x','x_automod','2026-01-01T00:00:00.000Z',1,0,1,'seed','automod');

-- ---- v4: budget governor (migrations/004_budget.sql for live DBs) ----
-- ONE row per UTC day with every day-to-date counter. Isolates accumulate in memory and flush with a single UPDATE (1 D1 write per flush).
CREATE TABLE IF NOT EXISTS usage(d TEXT PRIMARY KEY, req INTEGER NOT NULL DEFAULT 0, w INTEGER NOT NULL DEFAULT 0, r INTEGER NOT NULL DEFAULT 0, neu INTEGER NOT NULL DEFAULT 0,
  posts INTEGER NOT NULL DEFAULT 0, reacts INTEGER NOT NULL DEFAULT 0, imgs INTEGER NOT NULL DEFAULT 0, imgb INTEGER NOT NULL DEFAULT 0, regs INTEGER NOT NULL DEFAULT 0, shed INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
-- lifetime aggregate counters (stats page reads these instead of COUNT(*) scans); reconciled once a day by the cron
CREATE TABLE IF NOT EXISTS counters(k TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
