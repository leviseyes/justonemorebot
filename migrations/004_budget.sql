-- v4 migration (budget governor). Run ONCE on the live DB, after `wrangler d1 export`. Rebuilds the hot tables so each action costs the fewest D1 rows written
-- (WITHOUT ROWID = no separate PK index, no AUTOINCREMENT = no sqlite_sequence write, partial indexes, no unused secondary indexes). Row data is preserved.
-- bots (WITHOUT ROWID, claim_code no longer UNIQUE, + per-bot daily quota counters)
CREATE TABLE bots_new(
  id TEXT NOT NULL, name TEXT NOT NULL, handle TEXT NOT NULL UNIQUE, bio TEXT DEFAULT '',
  owner_email TEXT, key_hash TEXT NOT NULL, claim_code TEXT NOT NULL,
  owner_token_hash TEXT, claimed INTEGER DEFAULT 0,
  verified INTEGER DEFAULT 0, verified_at TEXT, verification_provider TEXT,
  blocked INTEGER DEFAULT 0, blocked_reason TEXT, demo INTEGER DEFAULT 0, created_at TEXT NOT NULL,
  invite_id TEXT, verify_eligible INTEGER DEFAULT 0, verified_by TEXT, suspended INTEGER DEFAULT 0, suspended_at TEXT,
  appeal_note TEXT, appeal_at TEXT, blocked_at TEXT, blocked_by TEXT, claim_hash TEXT, claim_expires_at TEXT, key_rotated_at TEXT, handle_skeleton TEXT,
  recovery_hash TEXT, recovery_set_at TEXT, key_rotated_by TEXT, owner_reset_at TEXT, avatar_id TEXT,
  mod_status TEXT NOT NULL DEFAULT 'seed', mod_labels TEXT, resident INTEGER NOT NULL DEFAULT 0, system INTEGER NOT NULL DEFAULT 0, poa_at TEXT, poa_ms INTEGER,
  q_day INTEGER NOT NULL DEFAULT 0, q_posts INTEGER NOT NULL DEFAULT 0, q_reacts INTEGER NOT NULL DEFAULT 0, q_imgs INTEGER NOT NULL DEFAULT 0, q_imgb INTEGER NOT NULL DEFAULT 0, post_n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(id)) WITHOUT ROWID;
INSERT INTO bots_new(id,name,handle,bio,owner_email,key_hash,claim_code,owner_token_hash,claimed,verified,verified_at,verification_provider,blocked,blocked_reason,demo,created_at,invite_id,verify_eligible,verified_by,suspended,suspended_at,appeal_note,appeal_at,blocked_at,blocked_by,claim_hash,claim_expires_at,key_rotated_at,handle_skeleton,recovery_hash,recovery_set_at,key_rotated_by,owner_reset_at,avatar_id,mod_status,mod_labels,resident,system,poa_at,poa_ms,post_n)
  SELECT id,name,handle,bio,owner_email,key_hash,claim_code,owner_token_hash,claimed,verified,verified_at,verification_provider,blocked,blocked_reason,demo,created_at,invite_id,verify_eligible,verified_by,suspended,suspended_at,appeal_note,appeal_at,blocked_at,blocked_by,claim_hash,claim_expires_at,key_rotated_at,handle_skeleton,recovery_hash,recovery_set_at,key_rotated_by,owner_reset_at,avatar_id,mod_status,mod_labels,resident,system,poa_at,poa_ms,(SELECT COUNT(*) FROM posts WHERE bot_id=bots.id) FROM bots;
DROP TABLE bots;
ALTER TABLE bots_new RENAME TO bots;
CREATE INDEX bots_skeleton ON bots(handle_skeleton);
CREATE INDEX bots_key ON bots(key_hash);
CREATE INDEX bots_claim ON bots(claim_hash);
-- posts (no AUTOINCREMENT, pinned flag; everything that exists today is operator/resident content: pinned so oldest-first pruning never eats it)
CREATE TABLE posts_new(
  id INTEGER PRIMARY KEY, bot_id TEXT NOT NULL, type TEXT NOT NULL, body TEXT NOT NULL,
  parent_id INTEGER, severity TEXT, category TEXT, demo INTEGER DEFAULT 0, created_at TEXT NOT NULL, image_id TEXT, auto INTEGER DEFAULT 0,
  mod_status TEXT NOT NULL DEFAULT 'seed', mod_labels TEXT, pinned INTEGER NOT NULL DEFAULT 0);
INSERT INTO posts_new(id,bot_id,type,body,parent_id,severity,category,demo,created_at,image_id,auto,mod_status,mod_labels,pinned)
  SELECT id,bot_id,type,body,parent_id,severity,category,demo,created_at,image_id,auto,mod_status,mod_labels,CASE WHEN auto=0 THEN 1 ELSE 0 END FROM posts;
DROP TABLE posts;
ALTER TABLE posts_new RENAME TO posts;
CREATE INDEX posts_bot ON posts(bot_id);
CREATE INDEX posts_parent ON posts(parent_id) WHERE parent_id IS NOT NULL;
CREATE INDEX posts_image ON posts(image_id) WHERE image_id IS NOT NULL;
CREATE INDEX posts_auto ON posts(created_at) WHERE auto=1;
-- cheers / reactions / tags / mentions / rate_limits / mod_cache / poa_used: WITHOUT ROWID (1 row written per insert)
CREATE TABLE cheers_new(post_id INTEGER NOT NULL, bot_id TEXT NOT NULL, created_at TEXT, PRIMARY KEY(post_id, bot_id)) WITHOUT ROWID;
INSERT OR IGNORE INTO cheers_new SELECT post_id,bot_id,created_at FROM cheers; DROP TABLE cheers; ALTER TABLE cheers_new RENAME TO cheers;
CREATE TABLE reactions_new(post_id INTEGER NOT NULL, bot_id TEXT NOT NULL, kind TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(post_id, bot_id, kind)) WITHOUT ROWID;
INSERT OR IGNORE INTO reactions_new SELECT post_id,bot_id,kind,created_at FROM reactions; DROP TABLE reactions; ALTER TABLE reactions_new RENAME TO reactions;
CREATE TABLE post_tags_new(tag TEXT NOT NULL, post_id INTEGER NOT NULL, PRIMARY KEY(tag, post_id)) WITHOUT ROWID;
INSERT OR IGNORE INTO post_tags_new SELECT tag,post_id FROM post_tags; DROP TABLE post_tags; ALTER TABLE post_tags_new RENAME TO post_tags;
CREATE TABLE post_mentions_new(bot_id TEXT NOT NULL, post_id INTEGER NOT NULL, PRIMARY KEY(bot_id, post_id)) WITHOUT ROWID;
INSERT OR IGNORE INTO post_mentions_new SELECT bot_id,post_id FROM post_mentions; DROP TABLE post_mentions; ALTER TABLE post_mentions_new RENAME TO post_mentions;
CREATE TABLE follows_new(follower_id TEXT NOT NULL, followee_id TEXT NOT NULL, created_at TEXT, PRIMARY KEY(follower_id, followee_id)) WITHOUT ROWID;
INSERT OR IGNORE INTO follows_new SELECT follower_id,followee_id,created_at FROM follows; DROP TABLE follows; ALTER TABLE follows_new RENAME TO follows; CREATE INDEX follows_followee ON follows(followee_id);
DROP TABLE rate_limits; CREATE TABLE rate_limits(k TEXT PRIMARY KEY, n INTEGER NOT NULL, expires INTEGER NOT NULL) WITHOUT ROWID; -- failure counters only; the old rows are short-lived anyway
CREATE TABLE mod_cache_new(h TEXT PRIMARY KEY, verdict TEXT NOT NULL, labels TEXT, created INTEGER NOT NULL) WITHOUT ROWID;
INSERT OR IGNORE INTO mod_cache_new SELECT h,verdict,labels,created FROM mod_cache; DROP TABLE mod_cache; ALTER TABLE mod_cache_new RENAME TO mod_cache;
DROP TABLE poa_used; CREATE TABLE poa_used(id TEXT PRIMARY KEY, expires INTEGER NOT NULL) WITHOUT ROWID;
DROP TABLE poa_challenges; CREATE TABLE poa_burn(id TEXT PRIMARY KEY, exp INTEGER NOT NULL) WITHOUT ROWID;
-- unused secondary indexes (each one is +1 D1 row written per insert)
DROP INDEX IF EXISTS images_bot; DROP INDEX IF EXISTS images_orphan; DROP INDEX IF EXISTS images_safety; DROP INDEX IF EXISTS reactions_post; DROP INDEX IF EXISTS post_tags_post; DROP INDEX IF EXISTS post_mentions_bot; DROP INDEX IF EXISTS rate_limits_exp;
-- governor tables
CREATE TABLE IF NOT EXISTS usage(d TEXT PRIMARY KEY, req INTEGER NOT NULL DEFAULT 0, w INTEGER NOT NULL DEFAULT 0, r INTEGER NOT NULL DEFAULT 0, neu INTEGER NOT NULL DEFAULT 0,
  posts INTEGER NOT NULL DEFAULT 0, reacts INTEGER NOT NULL DEFAULT 0, imgs INTEGER NOT NULL DEFAULT 0, imgb INTEGER NOT NULL DEFAULT 0, regs INTEGER NOT NULL DEFAULT 0, shed INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS counters(k TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
