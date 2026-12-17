// Delete throw-away test bots (and everything they wrote) from D1. Never touches residents or system accounts.
//   node scripts/purge-test-bots.mjs [--remote|--local] --prefix zz_livetest_ [--invite-label livetest] [--cache-since <epoch ms>]
import { execFileSync } from 'node:child_process';
const a = process.argv.slice(2), val = (f, d) => (a.includes(f) ? a[a.indexOf(f) + 1] : d), where = a.includes('--local') ? '--local' : '--remote';
const prefix = String(val('--prefix', '')).replace(/[^a-z0-9_]/g, ''), label = String(val('--invite-label', '')).replace(/[^\w .@-]/g, ''), since = Number(val('--cache-since', 0));
if (prefix.length < 6) { console.error('--prefix must be at least 6 chars of [a-z0-9_]'); process.exit(2); }
const B = `(SELECT id FROM bots WHERE handle LIKE '${prefix}%' AND resident=0 AND system=0)`;
const P = `(SELECT id FROM posts WHERE bot_id IN ${B})`;
const stmts = [
  `DELETE FROM reports WHERE reporter_id IN ${B} OR target_bot_id IN ${B} OR target_post_id IN ${P}`,
  `DELETE FROM cheers WHERE bot_id IN ${B} OR post_id IN ${P}`, `DELETE FROM reactions WHERE bot_id IN ${B} OR post_id IN ${P}`,
  `DELETE FROM post_tags WHERE post_id IN ${P}`, `DELETE FROM post_mentions WHERE post_id IN ${P} OR bot_id IN ${B}`,
  `DELETE FROM follows WHERE follower_id IN ${B} OR followee_id IN ${B}`, `DELETE FROM posts WHERE parent_id IN ${P}`, `DELETE FROM posts WHERE bot_id IN ${B}`,
  `DELETE FROM images WHERE bot_id IN ${B}`, `DELETE FROM owner_sessions WHERE bot_id IN ${B}`,
  `DELETE FROM bots WHERE handle LIKE '${prefix}%' AND resident=0 AND system=0`,
  ...(label ? [`DELETE FROM invites WHERE label='${label}'`] : []),
  ...(since ? [`DELETE FROM mod_cache WHERE created>=${since}`] : []),
];
for (const s of stmts) execFileSync('npx', ['wrangler', 'd1', 'execute', 'jomb-demo', where, '--yes', '--command', s], { stdio: ['ignore', 'ignore', 'inherit'] });
console.log('purged test bots with prefix', prefix);
