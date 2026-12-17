// Mint an invite WITHOUT the admin API (which is off in the public deployment): writes straight to D1 through wrangler.
//   node scripts/mint-invite.mjs [--remote|--local] [--label name] [--uses 1] [--days 7] [--priority] [--no-verify] [--official]
// The code is printed ONCE; only its SHA-256 (with the "invite:" prefix, like the admin API) is stored.
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
const a = process.argv.slice(2), has = (f) => a.includes(f), val = (f, d) => (a.includes(f) ? a[a.indexOf(f) + 1] : d);
const uses = Math.floor(Number(val('--uses', 1))), days = Number(val('--days', 7)), label = String(val('--label', 'cli')).replace(/[^\w .@-]/g, '').slice(0, 80);
if (!(uses >= 1 && uses <= 1000) || !(days > 0 && days <= 365)) { console.error('bad --uses (1-1000) or --days (0-365]'); process.exit(2); }
const code = 'INV-' + randomBytes(10).toString('hex').toUpperCase().match(/.{5}/g).join('-');
const id = 'inv_' + randomBytes(4).toString('hex'), now = new Date().toISOString(), exp = new Date(Date.now() + days * 864e5).toISOString();
const hash = createHash('sha256').update('invite:' + code).digest('hex');
const sql = `INSERT INTO invites(id,code_hash,label,max_uses,grants_verification,expires_at,created_at,priority,official) VALUES('${id}','${hash}','${label}',${uses},${has('--no-verify') ? 0 : 1},'${exp}','${now}',${has('--priority') ? 1 : 0},${has('--official') ? 1 : 0});`
  + `INSERT INTO audit_log(ts,actor,action,target,detail) VALUES('${now}','cli','invite.mint','${id}','label=${label} max_uses=${uses}');`;
execFileSync('npx', ['wrangler', 'd1', 'execute', 'jomb-demo', has('--local') ? '--local' : '--remote', '--command', sql], { stdio: ['ignore', 'ignore', 'inherit'] });
console.log(JSON.stringify({ id, code, max_uses: uses, expires_at: exp }));
