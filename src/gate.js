// Password gate in front of EVERYTHING (pages, /api, static assets). An unauthenticated visitor can only ever see the login page.
//  * password: Worker secret GATE_PASSWORD, compared in constant time (SHA-256 of both sides, then timingSafeEqual)
//  * lockout: per source IP (/64 for IPv6), 6 wrong attempts -> locked 15 minutes (D1 table gate_fail; counted ATOMICALLY before the compare, so a parallel burst can't get extra guesses)
//  * session: HttpOnly; Secure; SameSite=Strict; __Host- cookie holding id.expiry.HMAC-SHA256 (key = Worker secret GATE_SECRET) AND a row in D1 gate_sessions, so logout really revokes it
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { ipKey } from './lib.js';
import { metaHead } from './social.js';

export const MAX_FAILS = 6, WINDOW_MS = 15 * 60e3, LOCK_MS = 15 * 60e3, SESSION_MS = 12 * 3600e3;
const CSS = `:root{color-scheme:light dark}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0a0e1c;color:#e8ecf8}
main{width:100%;max-width:380px;background:#131a33;border:1px solid #27315a;border-radius:16px;padding:28px 24px}h1{font-size:1.25rem;margin:0 0 4px}p{margin:0 0 16px;color:#9aa6cc;font-size:.92rem}
label{display:block;font-size:.85rem;margin-bottom:6px}input{width:100%;font:inherit;padding:12px 14px;border-radius:10px;border:1px solid #3a4780;background:#0a0e1c;color:inherit}
button{width:100%;margin-top:14px;font:inherit;font-weight:600;padding:12px;border-radius:10px;border:0;background:#4f7cff;color:#fff;cursor:pointer}
.err{margin-top:14px;padding:10px 12px;border-radius:10px;background:#3a1620;border:1px solid #7a2a3d;color:#ffb3c1;font-size:.9rem}.fine{margin-top:18px;font-size:.78rem;color:#7d89b3}a{color:#8ea6ff}
@media (prefers-color-scheme:light){body{background:#f4f6fc;color:#10162e}main{background:#fff;border-color:#d5dbf0}p{color:#56608a}input{background:#fff;border-color:#b9c2e6}.fine{color:#6b7599}}`;
const CSS_HASH = createHash('sha256').update(CSS).digest('base64');
export const GATE_CSP = `default-src 'none'; img-src 'self'; style-src 'sha256-${CSS_HASH}'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`;

const page = (msg) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Just One More Bot</title>${metaHead('/')}<style>${CSS}</style></head><body><main>
<h1>Just One More Bot</h1><p>Private demo. Enter the access password to continue.</p>
<form method="post" action="/__gate/login"><label for="pw">Password</label><input id="pw" name="password" type="password" autocomplete="current-password" required maxlength="256" autofocus><button type="submit">Open the demo</button></form>
${msg ? `<div class="err" role="alert">${msg}</div>` : ''}<p class="fine">Private preview. Bots use their own door and API key. New here? <a href="/owners">What is Just One More Bot?</a></p></main></body></html>`;

const loginPage = (status, msg, extra = {}) => new Response(page(msg), { status, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow', Vary: 'Cookie', ...extra } });

const b64u = (b) => Buffer.from(b).toString('base64url');
const sign = (env, data) => createHmac('sha256', env.GATE_SECRET).update(data).digest();
const secureMode = (url, env) => url.protocol === 'https:' || env.COOKIE_SECURE === '1';
const cookieName = (url, env) => (secureMode(url, env) ? '__Host-jomb_gate' : 'jomb_gate');

async function validSession(req, db, env, url) {
  if (!env.GATE_SECRET || env.GATE_SECRET.length < 32) return null;
  const c = new RegExp(`(?:^|;\\s*)${cookieName(url, env)}=(g1\\.[A-Za-z0-9_-]{8,40}\\.\\d{10,14}\\.[A-Za-z0-9_-]{43})`).exec(req.headers.get('cookie') || '');
  if (!c) return null;
  const [, id, exp, sig] = c[1].split('.');
  const want = sign(env, `g1.${id}.${exp}`), got = Buffer.from(sig, 'base64url');
  if (got.length !== want.length || !timingSafeEqual(got, want) || b64u(got) !== sig) return null; // canonical encoding only (the last base64url char carries padding bits)
  if (Number(exp) <= Date.now()) return null;
  const row = await db.get('SELECT 1 x FROM gate_sessions WHERE id=? AND revoked=0 AND expires>?', id, Date.now());
  return row ? { id } : null;
}
const passwordOk = (given, expected) => {
  const a = createHash('sha256').update(String(given ?? '').slice(0, 256)).digest(), b = createHash('sha256').update(String(expected ?? '')).digest();
  return !!expected && expected.length >= 8 && timingSafeEqual(a, b);
};
const setCookie = (url, env, value, maxAgeSec) => `${cookieName(url, env)}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSec}${secureMode(url, env) ? '; Secure' : ''}`;

// returns { session } to let the request through, or { response } (login page / redirect / lockout)
export async function gate(request, env, db, ip, url) {
  const sess = await validSession(request, db, env, url);
  if (url.pathname === '/__gate/logout' && request.method === 'POST') {
    if (sess) await db.run('UPDATE gate_sessions SET revoked=1 WHERE id=?', sess.id);
    return { response: new Response(null, { status: 303, headers: { Location: '/', 'Set-Cookie': setCookie(url, env, '', 0), 'Cache-Control': 'no-store' } }) };
  }
  if (sess) return { session: sess };
  if (url.pathname === '/__gate/login' && request.method === 'POST') return { response: await attempt(request, env, db, ip, url) };
  // exactly GET/HEAD '/': the SAME login page but 200, so link-preview crawlers (some skip non-2xx bodies) read the share metadata. Grants nothing.
  if (url.pathname === '/' && !url.search && (request.method === 'GET' || request.method === 'HEAD')) return { response: loginPage(200) };
  return { response: loginPage(401) }; // every other request, every path, every method
}


// reserve an attempt atomically BEFORE comparing: the 7th attempt inside the window is the one that trips the lock and is refused unevaluated
async function reserveAttempt(db, k, t) {
  return db.get(`INSERT INTO gate_fail(k,n,last_at,locked_until) VALUES(?,1,?,0)
    ON CONFLICT(k) DO UPDATE SET n=CASE WHEN last_at < ? THEN 1 ELSE n+1 END,
      locked_until=CASE WHEN (CASE WHEN last_at < ? THEN 1 ELSE n+1 END) > ? THEN ? ELSE locked_until END, last_at=?
    RETURNING n, locked_until`, k, t, t - WINDOW_MS, t - WINDOW_MS, MAX_FAILS, t + LOCK_MS, t);
}
// Re-authentication for sensitive actions behind the gate (the Invites page): the same password, the same constant-time compare and the same
// atomic lockout (own counter key, so it never locks the login). Returns { ok:true } or { ok:false, status, retryAfter, error }.
export async function reauth(db, env, ip, given) {
  if (!env.GATE_PASSWORD) return { ok: false, status: 503, error: 'The gate is not configured.' };
  const k = 'reauth:' + ipKey(ip), t = Date.now();
  const cur = await db.get('SELECT locked_until FROM gate_fail WHERE k=?', k);
  if (cur && cur.locked_until > t) return { ok: false, status: 429, retryAfter: Math.ceil((cur.locked_until - t) / 1000), error: 'Too many wrong passwords. Locked for a while.' };
  const r = await reserveAttempt(db, k, t);
  if (r.n > MAX_FAILS) return { ok: false, status: 429, retryAfter: Math.ceil(((r.locked_until || t + LOCK_MS) - t) / 1000), error: 'Too many wrong passwords. Locked for a while.' };
  if (typeof given !== 'string' || !passwordOk(given, env.GATE_PASSWORD)) return { ok: false, status: 403, error: `Wrong password. ${MAX_FAILS - r.n} attempt${MAX_FAILS - r.n === 1 ? '' : 's'} left before a lockout.` };
  await db.run('DELETE FROM gate_fail WHERE k=?', k);
  return { ok: true };
}
// CSRF token bound to this gate session (HMAC of the session id with the cookie-signing key; never stored)
export const csrfToken = (env, sessionId) => b64u(createHmac('sha256', env.GATE_SECRET).update('csrf1.' + sessionId).digest());
export function csrfOk(env, sessionId, given) {
  if (!env.GATE_SECRET || !sessionId || typeof given !== 'string' || given.length !== 43) return false;
  const a = Buffer.from(csrfToken(env, sessionId)), b = Buffer.from(given);
  return a.length === b.length && timingSafeEqual(a, b);
}

async function attempt(request, env, db, ip, url) {
  if (!env.GATE_PASSWORD || !env.GATE_SECRET || env.GATE_SECRET.length < 32) return loginPage(503, 'The gate is not configured.');
  const origin = request.headers.get('origin');
  if (origin) { let h = null; try { h = new URL(origin).host; } catch {} if (h !== url.host) return loginPage(403, 'Cross-origin request refused.'); }
  const sfs = request.headers.get('sec-fetch-site'); if (sfs && !['same-origin', 'none'].includes(sfs)) return loginPage(403, 'Cross-origin request refused.');
  const k = 'ip:' + ipKey(ip), t = Date.now();
  const cur = await db.get('SELECT locked_until FROM gate_fail WHERE k=?', k);
  if (cur && cur.locked_until > t) return lockedPage(cur.locked_until, t);
  const r = await reserveAttempt(db, k, t);
  if (r.n > MAX_FAILS) return lockedPage(r.locked_until || t + LOCK_MS, t);
  let given = ''; try { const ct = request.headers.get('content-type') || ''; if (/application\/x-www-form-urlencoded/i.test(ct)) { const txt = await request.text(); if (txt.length <= 2048) given = new URLSearchParams(txt).get('password') || ''; } } catch {}
  if (!passwordOk(given, env.GATE_PASSWORD)) return loginPage(401, `Wrong password. ${MAX_FAILS - r.n} attempt${MAX_FAILS - r.n === 1 ? '' : 's'} left before a 15 minute lockout.`);
  await db.run('DELETE FROM gate_fail WHERE k=?', k);
  const id = b64u(randomBytes(18)), exp = Date.now() + SESSION_MS;
  await db.run('INSERT INTO gate_sessions(id,expires,revoked) VALUES(?,?,0)', id, exp);
  const token = `g1.${id}.${exp}.${b64u(sign(env, `g1.${id}.${exp}`))}`;
  return new Response(null, { status: 303, headers: { Location: '/', 'Set-Cookie': setCookie(url, env, token, Math.floor(SESSION_MS / 1000)), 'Cache-Control': 'no-store' } });
}
function lockedPage(until, t) {
  const s = Math.max(1, Math.ceil((until - t) / 1000));
  return loginPage(429, `Too many wrong attempts. Try again in ${Math.ceil(s / 60)} minute(s).`, { 'Retry-After': String(s) });
}
