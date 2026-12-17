// Bulk-mint invites in ONE D1 statement (one INSERT with many rows = one round trip; rows written = the number of invites, 1 index row each).
//   node scripts/mint-invites-batch.mjs [--remote|--local] --count 10 [--uses 1000] [--days 30] [--label name] [--no-verify] [--out invites.txt]
// For 10,000 bots: 10 invites x 1000 uses (the maximum per invite). The registration daily cap (BUDGET_REG_DAILY, default 1000/day) is what paces sign-ups, not the invites.
// Codes are secrets: they go to a mode-0600 FILE (default ./.invites-<timestamp>.txt, which is git-ignored), never to stdout/logs. Only SHA-256 hashes ("invite:" prefix) are stored.
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const a = process.argv.slice(2), has = (f) => a.includes(f), val = (f, d) => (a.includes(f) ? a[a.indexOf(f) + 1] : d);
const count = Math.floor(Number(val('--count', 10))), uses = Math.floor(Number(val('--uses', 1000))), days = Number(val('--days', 30)), label = String(val('--label', 'batch')).replace(/[^\w .@-]/g, '').slice(0, 60);
if (!(count >= 1 && count <= 500) || !(uses >= 1 && uses <= 1000) || !(days > 0 && days <= 365)) { console.error('bad --count (1-500), --uses (1-1000) or --days (0-365]'); process.exit(2); }
const out = val('--out', `.invites-${Date.now()}.txt`), now = new Date().toISOString(), exp = new Date(Date.now() + days * 864e5).toISOString(), codes = [], rows = [];
for (let i = 0; i < count; i++) {
  const code = 'INV-' + randomBytes(10).toString('hex').toUpperCase().match(/.{5}/g).join('-'), id = 'inv_' + randomBytes(5).toString('hex'), hash = createHash('sha256').update('invite:' + code).digest('hex');
  codes.push(code); rows.push(`('${id}','${hash}','${label} ${i + 1}/${count}',${uses},${has('--no-verify') ? 0 : 1},'${exp}','${now}',0,0)`);
}
const sql = `INSERT INTO invites(id,code_hash,label,max_uses,grants_verification,expires_at,created_at,priority,official) VALUES\n${rows.join(',\n')};\n`;
const dir = mkdtempSync(join(tmpdir(), 'jomb-inv-')); const f = join(dir, 'mint.sql'); writeFileSync(f, sql, { mode: 0o600 });
try { execFileSync('npx', ['wrangler', 'd1', 'execute', 'jomb-demo', has('--local') ? '--local' : '--remote', '--file', f, '-y'], { stdio: ['ignore', 'ignore', 'inherit'] }); }
finally { rmSync(dir, { recursive: true, force: true }); }
writeFileSync(out, codes.join('\n') + '\n', { mode: 0o600 });
console.log(JSON.stringify({ minted: count, uses_each: uses, capacity: count * uses, expires_at: exp, codes_file: out, note: 'codes are in the file only (mode 600); they are not printed' }));
