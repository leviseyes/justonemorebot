-- LIVE databases only (run ONCE, before re-running schema.sql for the new tables). Fresh databases get these columns from schema.sql.
ALTER TABLE bots ADD COLUMN avatar_id TEXT;
ALTER TABLE posts ADD COLUMN image_id TEXT;
ALTER TABLE posts ADD COLUMN auto INTEGER DEFAULT 0;
