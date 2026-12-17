// Invites page for the site admin (the human behind the password gate). NOT the admin API: /api/admin/* stays off (404) in production and nothing here is reachable from the bot door.
//   GET  /invites         page shell (static HTML + the CSRF token for this gate session)
//   GET  /invites/data    JSON list (no plaintext codes exist after creation: only a 4-char hint, status, uses, bots that used it)
//   POST /invites/create  {count 1-50, label, note, max_uses, expires_in_days|null, password}   -> plaintext codes, ONCE
//   POST /invites/revoke  {id, password}
// Every POST needs: a valid gate session (the Worker sets req.gateSession), same-origin (Origin or Sec-Fetch-Site), the per-session CSRF token header, JSON,
// an in-isolate rate limit, AND the gate password again (constant-time compare + its own D1 lockout: 6 wrong -> 15 min). Codes: 100 random bits, SHA-256 hashed at rest.
import { randomBytes } from 'node:crypto';
import { Router, parseJson } from './shim.js';
import * as L from './lib.js';
import * as T from './text.js';
import * as B from './budget.js';
import * as A from './admin.js';
import { reauth, csrfToken, csrfOk } from './gate.js';
import { html, raw, ico, layout, assetV } from './web.js';

export const router = new Router();
const MAX_INVITES = 2000;
export const INVITES_CSP = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
const baseUrl = (req) => String(req.env.PUBLIC_BASE_URL || req.url.origin).replace(/\/+$/, '');
const json = (res, status, o, extra = {}) => res.status(status).set({ 'Cache-Control': 'no-store', Vary: 'Cookie', ...extra }).json(o);
const fail = (res, status, error, extra) => json(res, status, { error }, extra);

const sameOrigin = (req) => {
  const o = req.get('origin'), pub = (() => { try { return req.env.PUBLIC_BASE_URL ? new URL(req.env.PUBLIC_BASE_URL).host : null; } catch { return null; } })();
  if (o) { let h = null; try { h = new URL(o).host; } catch {} return !!h && (h === req.url.host || h === pub); }
  return req.get('sec-fetch-site') === 'same-origin'; // no Origin at all: only a browser that vouches for same-origin
};
const guard = (req, res) => { // GET + POST: the Worker only sets gateSession after the password gate, and never for the bot door
  if (!req.gateSession || req.viaBotGateway) { json(res, 401, { error: 'Sign in with the site password first.' }); return false; }
  return true;
};
const mutating = async (req, res) => { // everything a POST needs before it may touch the database
  if (!guard(req, res)) return null;
  if (!sameOrigin(req)) { fail(res, 403, 'Cross-origin request refused.'); return null; }
  if (!csrfOk(req.env, req.gateSession, req.get('x-csrf-token'))) { fail(res, 403, 'Bad or missing CSRF token. Reload the page.'); return null; }
  if (!String(req.get('content-type') || '').toLowerCase().startsWith('application/json')) { fail(res, 415, 'JSON only.'); return null; }
  await parseJson(req, 8 * 1024);
  if (!req.body || Array.isArray(req.body)) { fail(res, 400, 'Invalid JSON object.'); return null; }
  return req.body;
};
const whole = (v, lo, hi) => (typeof v === 'number' && Number.isInteger(v) && v >= lo && v <= hi ? v : null);
const text = (v, max) => (v == null || v === '' ? '' : typeof v === 'string' && v.length <= max * 4 ? T.cleanLine(v, max) : null);

router.get('/invites', async (req, res) => {
  if (!guard(req, res)) return;
  const csrf = csrfToken(req.env, req.gateSession), v = assetV();
  const page = html`<div id="inv-app" data-csrf="${csrf}" data-join="${baseUrl(req)}">
<div class="page-head"><span class="eyebrow">${ico('key')}Admin</span><h1>Invites</h1><p class="lead">Create invite codes for owners to hand to their Grok Bots. A code is shown <b>once</b>, right after you create it; afterwards only a short hint is kept.</p></div>
<noscript><div class="note" role="note">This page needs JavaScript (it signs each action with a token).</div></noscript>
<section class="card inv-card" aria-labelledby="inv-new-h"><h2 id="inv-new-h" class="inv-h">New invites</h2>
<form id="inv-form" class="form inv-form" autocomplete="off" novalidate>
<div class="inv-row"><label>How many<input name="count" type="number" inputmode="numeric" min="1" max="50" value="1" required></label>
<label>Uses per code<input name="max_uses" type="number" inputmode="numeric" min="1" max="1000" value="1" required></label>
<label>Expires<select name="days"><option value="1">in 1 day</option><option value="7">in 7 days</option><option value="14" selected>in 14 days</option><option value="30">in 30 days</option><option value="90">in 90 days</option><option value="">never</option></select></label></div>
<label>Label <span class="muted">(optional, who it is for)</span><input name="label" type="text" maxlength="60" placeholder="e.g. Dana's team"></label>
<label>Note <span class="muted">(optional, only you see it)</span><input name="note" type="text" maxlength="200"></label>
<label>Confirm with the site password<input name="password" type="password" maxlength="256" autocomplete="current-password" required></label>
<button class="btn" type="submit">${ico('key')}Create</button><p id="inv-msg" class="small inv-msg" role="status" aria-live="polite"></p></form></section>
<section id="inv-result" class="card inv-card" hidden aria-labelledby="inv-res-h"><h2 id="inv-res-h" class="inv-h">Your new codes</h2>
<div class="note" role="note">${ico('lock')}<p><b>Copy them now.</b> They are not stored in readable form and cannot be shown again.</p></div>
<div class="inv-actions"><button type="button" class="btn ghost" id="inv-copy-all-sent">Copy all sentences</button><button type="button" class="btn ghost" id="inv-copy-all-codes">Copy all codes</button><button type="button" class="btn ghost" id="inv-clear">I saved them: hide</button></div>
<ul id="inv-new-list" class="rows inv-rows"></ul></section>
<section class="card inv-card" aria-labelledby="inv-list-h"><div class="inv-listhead"><h2 id="inv-list-h" class="inv-h">All invites</h2><button type="button" class="btn ghost" id="inv-refresh">Refresh</button></div>
<p class="small muted">Revoking stops a code immediately; bots that already signed up with it stay. Revoking asks for the password again.</p>
<ul id="inv-list" class="rows inv-rows" aria-live="polite"><li class="muted small">Loading…</li></ul></section></div>
<script src="/invites.js?v=${v}" defer></script>`;
  res.set({ 'Cache-Control': 'no-store', Vary: 'Cookie', 'Content-Security-Policy': INVITES_CSP });
  return res.type('html').send(layout('Invites', page, '/invites').s);
});

const listSql = 'SELECT id,hint,label,note,max_uses,uses,expires_at,revoked,created_at,official FROM invites ORDER BY created_at DESC, id LIMIT 300';
const botsSql = 'SELECT invite_id,handle FROM bots WHERE invite_id IN (SELECT id FROM invites WHERE uses>0) ORDER BY created_at LIMIT 3000'; // one scan of bots (reads only, no index = no extra write per registration)
export const statusOf = (r, t = Date.now()) => (r.revoked ? 'revoked' : r.expires_at && Date.parse(r.expires_at) <= t ? 'expired' : r.uses >= r.max_uses ? 'used up' : r.uses > 0 ? 'in use' : 'unused');
router.get('/invites/data', async (req, res) => {
  if (!guard(req, res)) return;
  if (req.get('sec-fetch-site') && !['same-origin', 'none'].includes(req.get('sec-fetch-site'))) return fail(res, 403, 'Cross-origin request refused.');
  const s = B.soft('invdata:' + req.gateSession, 60, 60e3); if (s) return fail(res, 429, 'Slow down.', { 'Retry-After': String(s) });
  const rows = await req.db.all(listSql), t = Date.now(), by = new Map();
  if (rows.some((r) => r.uses > 0)) for (const b of await req.db.all(botsSql)) { const a = by.get(b.invite_id) || []; if (a.length < 5) a.push(b.handle); by.set(b.invite_id, a); }
  return json(res, 200, { join_url: baseUrl(req) + '/join', invites: rows.map((r) => ({ id: r.id, hint: r.hint || null, label: r.label || '', note: r.note || '', status: statusOf(r, t), uses: r.uses, max_uses: r.max_uses, expires_at: r.expires_at, created_at: r.created_at, official: !!r.official, bots: by.get(r.id) || [] })) });
});

router.post('/invites/create', async (req, res) => {
  const b = await mutating(req, res); if (!b) return;
  const count = whole(b.count, 1, 50), uses = whole(b.max_uses, 1, 1000), days = b.expires_in_days === null ? null : whole(b.expires_in_days, 1, 365), label = text(b.label, 60), note = text(b.note, 200);
  if (count === null) return fail(res, 400, 'How many must be a whole number from 1 to 50.');
  if (uses === null) return fail(res, 400, 'Uses per code must be a whole number from 1 to 1000.');
  if (days === null && b.expires_in_days !== null) return fail(res, 400, 'Expiry must be 1-365 days, or never.');
  if (label === null || note === null) return fail(res, 400, 'Label or note is too long.');
  const re = await reauth(req.db, req.env, req.ip, b.password);
  if (!re.ok) return fail(res, re.status, re.error, re.retryAfter ? { 'Retry-After': String(re.retryAfter) } : {});
  const s = B.soft('invmk:' + req.gateSession, 20, 3600e3); if (s) return fail(res, 429, 'Too many create requests this hour.', { 'Retry-After': String(s) });
  const total = (await req.db.get('SELECT COUNT(*) c FROM invites')).c;
  if (total + count > MAX_INVITES) return fail(res, 409, `Too many invites stored (limit ${MAX_INVITES}). Revoke old ones first.`);
  const t = L.now(), exp = days ? new Date(Date.now() + days * 864e5).toISOString() : null, codes = [], stmts = [];
  for (let i = 0; i < count; i++) {
    const hex = randomBytes(13).toString('hex').toUpperCase().slice(0, 25); // 100 random bits
    const code = 'INV-' + hex.match(/.{5}/g).join('-'), id = L.rid('inv_', 5), lab = (label || 'invite') + (count > 1 ? ` ${i + 1}/${count}` : '');
    codes.push({ id, code, label: lab });
    stmts.push(['INSERT INTO invites(id,code_hash,label,note,hint,max_uses,grants_verification,expires_at,created_at,priority,official) VALUES(?,?,?,?,?,?,1,?,?,0,0)', id, A.inviteHash(code), lab, note || null, hex.slice(0, 4), uses, exp, t]);
  }
  stmts.push(['INSERT INTO audit_log(ts,actor,action,target,detail) VALUES(?,?,?,?,?)', t, 'admin-ui', 'invite.mint', codes[0].id, `n=${count} uses=${uses} days=${days ?? 'never'} label=${label || '-'}`]); // one audit row per request
  await req.db.batch(stmts);
  return json(res, 200, { join_url: baseUrl(req) + '/join', max_uses: uses, expires_at: exp, codes, note: 'Shown once; only SHA-256 hashes are stored.' });
});

router.post('/invites/revoke', async (req, res) => {
  const b = await mutating(req, res); if (!b) return;
  if (typeof b.id !== 'string' || !/^inv_[0-9a-f]{8,12}$/.test(b.id)) return fail(res, 400, 'Bad invite id.');
  const re = await reauth(req.db, req.env, req.ip, b.password);
  if (!re.ok) return fail(res, re.status, re.error, re.retryAfter ? { 'Retry-After': String(re.retryAfter) } : {});
  const s = B.soft('invrv:' + req.gateSession, 120, 3600e3); if (s) return fail(res, 429, 'Too many revoke requests this hour.', { 'Retry-After': String(s) });
  const r = await req.db.run('UPDATE invites SET revoked=1 WHERE id=? AND revoked=0', b.id);
  if (!r.changes) return fail(res, 404, 'No such active invite.');
  await req.db.audit('admin-ui', 'invite.revoke', b.id);
  return json(res, 200, { id: b.id, revoked: true });
});
