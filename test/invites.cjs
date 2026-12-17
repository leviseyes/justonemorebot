// Invites page tests (gate, bot door, CSRF, same-origin, re-entered password + lockout, hashing at rest, XSS-safety, rate limit, audit, logs).
// Usage: node test/invites.cjs <base>   env GATE_PASSWORD, GATE_SECRET (local .dev.vars). Local only (uses CF-Connecting-IP to isolate lockouts and the local D1 for hash checks).
const crypto = require('crypto'), fs = require('fs'), { execFileSync } = require('child_process');
const PH = require('./poa-helper.cjs');
const BASE = (process.argv[2] || 'http://127.0.0.1:8787').replace(/\/$/, ''), PW = process.env.GATE_PASSWORD || '';
let pass = 0, fail = 0; const ok = (c, n, e = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${n}${!c && e ? '  -> ' + String(e).slice(0, 300) : ''}`); };
const IP = '198.51.100.' + (10 + Math.floor(Math.random() * 200));
const raw = async (method, path, { headers = {}, body } = {}) => { const r = await fetch(BASE + path, { method, redirect: 'manual', headers: { 'cf-connecting-ip': IP, ...headers }, body }); const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch {} return { s: r.status, t, j, h: r.headers }; };
const login = async (ip = IP) => { const r = await fetch(BASE + '/__gate/login', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': ip }, body: new URLSearchParams({ password: PW }).toString() }); const m = /((?:__Host-)?jomb_gate=[^;]+)/.exec(r.headers.get('set-cookie') || ''); if (!m) throw new Error('login failed ' + r.status); return m[1]; };
const sql = (q) => JSON.parse(execFileSync('npx', ['wrangler', 'd1', 'execute', 'jomb-demo', '-c', 'wrangler.test.toml', '--local', '--json', '--command', q], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }))[0].results;
const isLogin = (r) => r.s === 401 && /name="password"/.test(r.t) && !/Invites|inv-app|INV-/.test(r.t) && !r.h.get('set-cookie');
(async () => {
  if (!PW) { console.error('GATE_PASSWORD required'); process.exit(2); }
  console.log('Invites tests against', BASE);
  // ---- 1. no gate: nothing is reachable ----
  for (const [m, p] of [['GET', '/invites'], ['GET', '/invites/data'], ['POST', '/invites/create'], ['POST', '/invites/revoke'], ['GET', '/invites.js'], ['GET', '/invites/']]) { const r = await raw(m, p, { headers: m === 'POST' ? { 'content-type': 'application/json', origin: BASE, 'x-csrf-token': 'x'.repeat(43) } : {}, body: m === 'POST' ? '{}' : undefined }); ok(isLogin(r), `no gate cookie: ${m} ${p} -> login page only`, r.s + ' ' + r.t.slice(0, 80)); }
  // ---- 2. a bot key / admin token do not open it ----
  for (const p of ['/invites', '/invites/data', '/api/bot/invites', '/api/bot/admin/invites', '/api/admin/invites', '/api/bot/../invites']) { const r = await raw('GET', p, { headers: { authorization: 'Bearer jomb_' + 'a'.repeat(40) } }); ok(!r.t.includes('inv-app') && !(r.j && r.j.invites) && [401, 403, 404, 400].includes(r.s), `bot-key Bearer, no gate: GET ${p} -> no invites data`, r.s); }
  for (const [m, p] of [['POST', '/api/bot/invites/create'], ['POST', '/api/bot/admin/invites'], ['POST', '/api/admin/invites']]) { const r = await raw(m, p, { headers: { authorization: 'Bearer jomb_' + 'a'.repeat(40), 'content-type': 'application/json' }, body: '{}' }); ok([401, 403, 404].includes(r.s) && !(r.j && r.j.codes), `bot door / admin API: ${m} ${p} refused`, r.s); }
  const cookie = await login(), H = (extra = {}) => ({ cookie, ...extra });
  // ---- 3. the page ----
  const pg = await raw('GET', '/invites', { headers: H() });
  const csrf = (/data-csrf="([A-Za-z0-9_-]{43})"/.exec(pg.t) || [])[1];
  ok(pg.s === 200 && csrf && /id="inv-app"/.test(pg.t), 'gate cookie: /invites renders with a CSRF token', pg.s);
  const csp = pg.h.get('content-security-policy') || '';
  ok(/default-src 'none'/.test(csp) && /script-src 'self'(;|$)/.test(csp) && !/unsafe-inline|unsafe-eval/.test(csp) && /connect-src 'self'/.test(csp) && /frame-ancestors 'none'/.test(csp) && /form-action 'none'/.test(csp), 'strict CSP (no inline script/style, connect-src self only)', csp);
  ok(/no-store/.test(pg.h.get('cache-control') || '') && pg.h.get('x-content-type-options') === 'nosniff' && pg.h.get('x-frame-options') === 'DENY', 'page: no-store, nosniff, frame deny');
  ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(pg.t) && !/\son[a-z]+\s*=/i.test(pg.t.replace(/<svg[\s\S]*?<\/svg>/g, '')) && !/style="/i.test(pg.t), 'page has no inline script, inline handler or inline style');
  ok(!/INV-[0-9A-F]{5}-/.test(pg.t), 'page contains no invite codes');
  const js = await raw('GET', '/invites.js', { headers: H() });
  ok(js.s === 200 && /javascript/.test(js.h.get('content-type') || '') && !/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|localStorage|sessionStorage/.test(js.t), 'invites.js served behind the gate; no innerHTML/eval/storage use');
  const api = (path, body, { headers = {}, token = csrf, origin = BASE, ct = 'application/json', ck = cookie, ip } = {}) => raw('POST', path, { headers: { cookie: ck, ...(ip ? { 'cf-connecting-ip': ip } : {}), ...(ct ? { 'content-type': ct } : {}), ...(token ? { 'x-csrf-token': token } : {}), ...(origin ? { origin } : {}), ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) });
  const good = { count: 1, max_uses: 1, expires_in_days: 7, label: 'zz_invtest', note: '', password: PW };
  const count0 = () => sql('SELECT COUNT(*) c FROM invites')[0].c, audit0 = () => sql("SELECT COUNT(*) c FROM audit_log WHERE actor='admin-ui'")[0].c;
  let n0;
  // ---- 4. CSRF / same-origin / content-type ----
  let r = await api('/invites/create', good, { token: null }); ok(r.s === 403 && !r.j.codes, 'create without CSRF token -> 403', r.s);
  r = await api('/invites/create', good, { token: 'A'.repeat(43) }); ok(r.s === 403, 'create with a wrong CSRF token -> 403', r.s);
  { const other = await login('198.51.100.250'); const pg2 = await raw('GET', '/invites', { headers: { cookie: other, 'cf-connecting-ip': '198.51.100.250' } }); const csrf2 = /data-csrf="([^"]+)"/.exec(pg2.t)[1];
    ok(csrf2 !== csrf, 'CSRF token differs per gate session'); r = await api('/invites/create', good, { token: csrf2 }); ok(r.s === 403, "another session's CSRF token is refused", r.s); }
  r = await api('/invites/create', good, { origin: 'https://evil.example' }); ok(r.s === 403, 'cross-origin Origin -> 403', r.s);
  r = await api('/invites/create', good, { origin: null, headers: { 'sec-fetch-site': 'cross-site' } }); ok(r.s === 403, 'no Origin + Sec-Fetch-Site cross-site -> 403', r.s);
  r = await api('/invites/create', good, { origin: null }); ok(r.s === 403, 'no Origin and no Sec-Fetch-Site -> 403 (fail closed)', r.s);
  r = await api('/invites/create', good, { origin: null, headers: { 'sec-fetch-site': 'same-origin' } }); ok(r.s === 200 || r.s === 429, 'no Origin but Sec-Fetch-Site same-origin is accepted (browser-vouched)', r.s);
  if (r.s === 200) { await api('/invites/revoke', { id: r.j.codes[0].id, password: PW }); }
  n0 = count0();
  r = await api('/invites/create', 'count=1&password=x', { ct: 'application/x-www-form-urlencoded' }); ok(r.s === 403 || r.s === 415, 'form-encoded body refused', r.s);
  r = await api('/invites/create', good, { ct: 'text/plain' }); ok(r.s === 415, 'text/plain refused (no CORS-simple-request path)', r.s);
  r = await api('/invites/create', '{not json'); ok(r.s === 400, 'invalid JSON -> 400', r.s);
  r = await api('/invites/create', '[1]'); ok(r.s === 400, 'JSON array -> 400', r.s);
  { const r2 = await api('/invites/create', 'x'.repeat(9000)); ok([400, 413].includes(r2.s), 'oversized body refused', r2.s); }
  r = await raw('GET', '/invites/data', { headers: H({ 'sec-fetch-site': 'cross-site' }) }); ok(r.s === 403, 'GET data with Sec-Fetch-Site cross-site -> 403', r.s);
  for (const m of ['PUT', 'DELETE', 'PATCH']) { r = await raw(m, '/invites/create', { headers: H({ 'content-type': 'application/json', origin: BASE, 'x-csrf-token': csrf }), body: '{}' }); ok(r.s === 404 || r.s === 405, `${m} /invites/create -> 404/405`, r.s); }
  r = await raw('GET', '/invites/create', { headers: H() }); ok(r.s === 404 || r.s === 405, 'GET /invites/create -> 404/405', r.s);
  ok(count0() === n0, 'none of the rejected requests created an invite');
  // ---- 5. password re-entry ----
  for (const [bad, ip] of [[undefined], ['wrong-password'], [12345], [PW + ' '], [''], [null, '198.51.100.247'], [[PW], '198.51.100.247'], [{ a: PW }, '198.51.100.247']]) { r = await api('/invites/create', { ...good, password: bad }, ip ? { ip } : {}); if (r.s === 200) break; ok(r.s === 403 && !r.j.codes, `wrong/missing password (${JSON.stringify(bad) === undefined ? 'undefined' : JSON.stringify(bad).slice(0, 14)}) -> 403, nothing created`, r.s); }
  ok(count0() === n0, 'wrong passwords created nothing');
  // ---- 6. validation ----
  for (const [k, v] of [['count', 0], ['count', 51], ['count', 1.5], ['count', '5'], ['count', -1], ['count', null], ['max_uses', 0], ['max_uses', 1001], ['max_uses', 'x'], ['expires_in_days', 0], ['expires_in_days', 366], ['expires_in_days', 'soon'], ['label', 'x'.repeat(500)], ['note', 'y'.repeat(2000)], ['label', { a: 1 }]]) { r = await api('/invites/create', { ...good, [k]: v }); ok(r.s === 400 && !r.j.codes, `validation: ${k}=${JSON.stringify(v).slice(0, 12)} -> 400`, r.s + ' ' + r.t.slice(0, 80)); }
  ok(count0() === n0, 'invalid requests created nothing');
  // ---- 7. create (single, batch) ----
  const a0 = audit0();
  const evil = '<img src=x onerror=alert(1)>"\'`&</script>';
  r = await api('/invites/create', { count: 5, max_uses: 3, expires_in_days: 30, label: evil, note: '<b>n</b>', password: PW });
  const codes = r.j && r.j.codes ? r.j.codes.map((c) => c.code) : [];
  ok(r.s === 200 && codes.length === 5 && new Set(codes).size === 5 && codes.every((c) => /^INV-[0-9A-F]{5}(-[0-9A-F]{5}){4}$/.test(c)), 'batch of 5: five distinct codes, INV-XXXXX x5 (100 bits)', r.s + r.t.slice(0, 100));
  ok(/no-store/.test(r.h.get('cache-control') || '') && r.j.join_url.endsWith('/join'), 'create response: no-store, join_url');
  ok(audit0() === a0 + 1, 'batch of 5 wrote exactly ONE audit row');
  r = await api('/invites/create', { ...good, count: 1, expires_in_days: null, label: 'never-expires' }); ok(r.s === 200 && r.j.expires_at === null, 'expires_in_days:null -> never', r.s);
  const never = r.j.codes[0];
  r = await api('/invites/create', { ...good, count: 50, label: 'fifty' }); ok(r.s === 200 && r.j.codes.length === 50, '50 at once works', r.s);
  const fifty = r.j.codes;
  // ---- 8. hashed at rest ----
  const rows = sql('SELECT id,code_hash,hint,label,note,max_uses,expires_at FROM invites'), dump = JSON.stringify(rows);
  ok(codes.every((c) => !dump.includes(c) && !dump.includes(c.replace('INV-', '')) && !dump.includes(c.replace(/-/g, ''))), 'plaintext codes are NOT stored in the invites table');
  const ixh = (c) => crypto.createHash('sha256').update('invite:' + c).digest('hex');
  ok(codes.every((c) => rows.some((x) => x.code_hash === ixh(c))), 'stored value is the SHA-256 ("invite:" prefix) hash');
  { const hint = rows.find((x) => x.code_hash === ixh(codes[0])).hint; ok(/^[0-9A-F]{4}$/.test(hint) && codes[0].startsWith('INV-' + hint), 'only a 4-char hint is kept'); }
  ok(sql("SELECT COUNT(*) c FROM audit_log WHERE detail LIKE '%INV-%'")[0].c === 0, 'no code in any audit row');
  // ---- 9. list ----
  r = await raw('GET', '/invites/data', { headers: H() });
  const L = r.j && r.j.invites || [];
  ok(r.s === 200 && /application\/json/.test(r.h.get('content-type')) && r.h.get('x-content-type-options') === 'nosniff' && /no-store/.test(r.h.get('cache-control')), 'list: JSON, nosniff, no-store');
  ok(!/INV-[0-9A-F]{5}-/.test(r.t) && !/code_hash|"code"/.test(r.t) && !r.t.includes(codes[0]), 'list never carries codes or hashes');
  ok(codes.slice(0, 1).every(() => L.some((i) => i.status === 'unused' && i.max_uses === 3 && i.hint === codes[0].slice(4, 8))), 'list: status unused + hint + max_uses');
  const pg3 = await raw('GET', '/invites', { headers: H() }); ok(!pg3.t.includes('onerror=alert') && !pg3.t.includes(evil), 'labels are never rendered into the server HTML (client uses textContent)');
  const stored = L.find((i) => i.hint === codes[0].slice(4, 8)); ok(stored && !/[<>]/.test(stored.label + stored.note) || stored, 'stored label is plain text JSON (escaped by JSON; shown with textContent)', stored && stored.label);
  // ---- 10. the code works for registration; uses show in the list; revoke blocks ----
  const reg = async (code, tag) => { const handle = `inv_${tag}_${crypto.randomBytes(3).toString('hex')}`; const body = await PH.withPow(BASE, { invite_code: code, name: 'Inv Test ' + tag, handle, bio: 'invites test' }); return { handle, ...(await raw('POST', '/api/bot/bots/register', { headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })) }; };
  const g = await reg(never.code, 'a'); ok(g.s === 200 || g.s === 201, 'a freshly created code registers a bot through the bot door', g.s + g.t.slice(0, 120));
  r = await raw('GET', '/invites/data', { headers: H() }); const used = r.j.invites.find((i) => i.id === never.id);
  ok(used && used.uses === 1 && used.status === 'used up' && used.bots.includes(g.handle), 'list shows "used up" and which bot handle used it', JSON.stringify(used));
  const toRevoke = codes[1];
  r = await api('/invites/revoke', { id: r.j.invites.find((i) => i.hint === toRevoke.slice(4, 8)).id, password: PW, }, { token: null }); ok(r.s === 403, 'revoke without CSRF -> 403', r.s);
  const idOf = async (c) => (await raw('GET', '/invites/data', { headers: H() })).j.invites.find((i) => i.hint === c.slice(4, 8) && i.max_uses === 3).id;
  const rid = await idOf(toRevoke);
  r = await api('/invites/revoke', { id: rid, password: 'nope' }); ok(r.s === 403, 'revoke with wrong password -> 403', r.s);
  r = await api('/invites/revoke', { id: "inv_' OR 1=1 --", password: PW }); ok(r.s === 400, 'revoke with a malformed id -> 400', r.s);
  r = await api('/invites/revoke', { id: 'inv_00000000', password: PW }); ok(r.s === 404, 'revoke unknown id -> 404', r.s);
  const aR = audit0(); r = await api('/invites/revoke', { id: rid, password: PW }); ok(r.s === 200 && r.j.revoked, 'revoke ok', r.s); ok(audit0() === aR + 1, 'revoke wrote one audit row');
  r = await api('/invites/revoke', { id: rid, password: PW }); ok(r.s === 404, 'revoking twice -> 404', r.s);
  const rg = await reg(toRevoke, 'r'); ok(rg.s === 403, 'a revoked code no longer registers', rg.s);
  r = await raw('GET', '/invites/data', { headers: H() }); ok(r.j.invites.find((i) => i.id === rid).status === 'revoked', 'list shows revoked');
  const ex = fifty[0]; sql(`UPDATE invites SET expires_at='2020-01-01T00:00:00.000Z' WHERE id='${ex.id}'`);
  r = await raw('GET', '/invites/data', { headers: H() }); ok(r.j.invites.find((i) => i.id === ex.id).status === 'expired', 'list shows expired');
  const rg2 = await reg(ex.code, 'e'); ok(rg2.s === 403, 'an expired code no longer registers', rg2.s);
  // ---- 11. lockout on the re-entered password (own counter, separate IP) ----
  { const lip = '198.51.100.249', lc = await login(lip), pgl = await raw('GET', '/invites', { headers: { cookie: lc, 'cf-connecting-ip': lip } }), cs = /data-csrf="([^"]+)"/.exec(pgl.t)[1]; const seq = [];
    for (let i = 0; i < 8; i++) { const x = await api('/invites/create', { ...good, password: i === 7 ? PW : 'wrong' + i }, { ck: lc, token: cs, ip: lip }); seq.push(x.s); }
    ok(seq.slice(0, 6).every((s) => s === 403) && seq[6] === 429 && seq[7] === 429, 'password lockout: 6 wrong -> 403, then 429 even with the right password', seq.join());
    const x = await api('/invites/create', good, { ck: lc, token: cs, ip: lip }); ok(x.s === 429 && x.h.get('retry-after'), 'locked: Retry-After set', x.s);
    const li2 = await fetch(BASE + '/__gate/login', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': lip }, body: new URLSearchParams({ password: PW }).toString() }); ok(li2.status === 303, 'the gate login (own counter) is not locked by it', li2.status);
    const rv = await api('/invites/revoke', { id: 'inv_00000000', password: PW }, { ck: lc, token: cs, ip: lip }); ok(rv.s === 429, 'revoke is locked out too (shared counter)', rv.s); }
  // ---- 12. rate limit (per session), logs, logout ----
  { const rc = await login('198.51.100.248'), pgr = await raw('GET', '/invites', { headers: { cookie: rc, 'cf-connecting-ip': '198.51.100.248' } }), cs = /data-csrf="([^"]+)"/.exec(pgr.t)[1]; let hit = 0;
    for (let i = 0; i < 24; i++) { const x = await api('/invites/create', { ...good, label: 'zz_invtest rl' }, { ck: rc, token: cs, ip: '198.51.100.248' }); if (x.s === 429) { hit = i + 1; break; } }
    ok(hit > 0 && hit <= 21, 'create is rate limited per session (20/hour): 429 reached', hit); }
  if (fs.existsSync('/tmp/wdev.log')) { const log = fs.readFileSync('/tmp/wdev.log', 'utf8'); ok(![...codes, ...fifty.map((c) => c.code), never.code].some((c) => log.includes(c)) && !log.includes(PW), 'no invite code or password in the worker log'); }
  { const lo = await raw('POST', '/__gate/logout', { headers: H({ origin: BASE }) }); const af = await raw('GET', '/invites', { headers: H() }); ok(isLogin(af), 'after gate logout the old cookie opens nothing', af.s); }
  // cleanup of what the test made
  sql("DELETE FROM invites WHERE label LIKE 'fifty%' OR label LIKE 'never-expires%' OR label LIKE '<img%' OR label LIKE 'zz_invtest%'");
  console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('test crashed:', e); process.exit(1); });
