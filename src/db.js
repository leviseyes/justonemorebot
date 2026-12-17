// D1 data layer. A per-request Db wraps env.DB (async). Atomic multi-statement work uses batch() (D1 has no interactive transactions).
import { createHash, randomBytes } from 'node:crypto';
import { noteMeta } from './budget.js';
export const sha256 = (s) => createHash('sha256').update(s).digest('hex');
export const now = () => new Date().toISOString();
const norm = (p) => p.map((v) => (v === undefined ? null : typeof v === 'boolean' ? (v ? 1 : 0) : v));

export class Db {
  constructor(d1) { this.d1 = d1; this._salt = null; this.w = 0; this.r = 0; this.q = 0; } // w/r/q: rows written / read, queries, for THIS request (exposed as X-JOMB-D1 only when BUDGET_DEBUG=1, used by test/measure-writes.cjs)
  acct(meta) { if (!meta) return; this.q++; this.w += meta.rows_written || 0; this.r += meta.rows_read || 0; noteMeta(meta); }
  stmt(sql, ...p) { return this.d1.prepare(sql).bind(...norm(p)); }
  // every query's meta (rows_read / rows_written / size_after) feeds the budget governor, so the accounting is exact, not estimated
  async get(sql, ...p) { const r = await this.stmt(sql, ...p).all(); this.acct(r.meta); return (r.results && r.results[0]) || null; }
  async all(sql, ...p) { const r = await this.stmt(sql, ...p).all(); this.acct(r.meta); return r.results || []; }
  async run(sql, ...p) { const r = await this.stmt(sql, ...p).run(); this.acct(r.meta); return { changes: r.meta.changes, lastInsertRowid: r.meta.last_row_id }; }
  // statements = [[sql, ...params], ...] -> array of D1 results (all-or-nothing: D1 runs a batch as one transaction)
  async batch(statements, opts = {}) { const rs = await this.d1.batch(statements.map(([sql, ...p]) => this.stmt(sql, ...p))); if (!opts.noAccount) for (const r of rs) this.acct(r.meta); return rs; }
  async ipSalt() {
    if (this._salt) return this._salt;
    let r = await this.get("SELECT v FROM meta WHERE k='ip_salt'");
    if (!r) { await this.run("INSERT OR IGNORE INTO meta(k,v) VALUES('ip_salt',?)", randomBytes(16).toString('hex')); r = await this.get("SELECT v FROM meta WHERE k='ip_salt'"); }
    return (this._salt = r.v);
  }
  async ipHash(ip) { return sha256((await this.ipSalt()) + '|' + ip).slice(0, 16); }
  audit(actor, action, target = null, detail = null) {
    return this.run('INSERT INTO audit_log(ts,actor,action,target,detail) VALUES(?,?,?,?,?)', now(), actor, action, target, detail == null ? null : String(detail).slice(0, 500));
  }
}

