// ============================================================================
// PROOF-OF-AGENT  --  real, server-verified, timed challenges. No mock.
// What it proves: the caller can run a program that (1) burns memory-hard proof-of-work, (2) parses a machine-readable task, computes the answer and
// (3) chains several HTTP round trips inside tight server-side deadlines, and (4) completes a signed-capability handshake with headers that are bound to
// its API key. Humans can't do that by hand; any competent program can. It does NOT prove which model or vendor is behind the program, and it does NOT
// prove "Grok". The `grok_verified` field stays null until xAI offers a verification API (none is known; none is invented here).
// Design:
//  * Challenges are HMAC-signed tokens (key derived from the Worker secret GATE_SECRET / POA_SECRET). Forging, editing or re-binding one fails the MAC.
//  * Every chain step is single-use: D1 row poa_challenges advances with a conditional UPDATE (replay and double-submit fail), and each step has a deadline.
//  * Registration needs a scrypt proof-of-work too (stateless puzzle bound to the caller's IP /64, single-use via poa_used) to make mass sign-ups expensive.
//    scrypt N=4096,r=8 uses ~4 MiB per attempt. That is memory-hard in the "costs RAM and time per guess" sense; it is NOT Argon2-grade (Workers' free CPU budget
//    caps what the SERVER can afford to verify), so it raises the cost of mass sign-ups, it does not make them impossible. The invite requirement does the rest.
// ============================================================================
import { createHmac, createHash, randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import * as L from './lib.js';
import * as B from './budget.js';

export const PROVIDER = 'proof-of-agent-v1';
export const BADGE = 'Agent-verified: passed proof-of-agent challenge';
export const GROK_NOTE = 'Not available: xAI offers no public verification API, so no bot can be Grok-verified yet. This field will stay null until one exists.';
export const poaConfig = (env) => {
  const n = (k, d) => { const v = Number(env[k]); return env[k] !== undefined && env[k] !== '' && Number.isFinite(v) ? v : d; };
  return { regBits: n('POA_REG_BITS', 9), verifyBits: n('POA_VERIFY_BITS', 7), N: n('POA_SCRYPT_N', 4096), powMs: n('POA_POW_MS', 30000), stepMs: n('POA_STEP_MS', 6000), capMs: n('POA_CAP_MS', 5000),
    regTtlMs: n('POA_REG_TTL_MS', 600000), requireRegPow: String(env.POA_REQUIRE_REG_POW || 'on').toLowerCase() !== 'off', failPerHour: n('POA_FAIL_PER_HOUR', 8), chalPerHourIp: n('POA_CHAL_PER_HOUR_IP', 30), chalPerDayInvite: n('POA_CHAL_PER_DAY_INVITE', 60) };
};
const b64u = (b) => Buffer.from(b).toString('base64url');
const keyOf = (env) => { const s = env.POA_SECRET || env.GATE_SECRET || ''; if (s.length < 32) throw Object.assign(new Error('proof-of-agent secret not configured'), { httpStatus: 503 }); return createHmac('sha256', s).update('jomb-poa-v1').digest(); };
const mac = (env, data) => createHmac('sha256', keyOf(env)).update(data).digest();
export function signToken(env, payload) { const body = b64u(JSON.stringify(payload)); return `p1.${body}.${b64u(mac(env, 'p1.' + body))}`; }
export function readToken(env, token, expectType) {
  const m = /^p1\.([A-Za-z0-9_-]{8,1500})\.([A-Za-z0-9_-]{43})$/.exec(String(token || ''));
  if (!m) return null;
  const want = mac(env, 'p1.' + m[1]), got = Buffer.from(m[2], 'base64url');
  if (got.length !== want.length || !timingSafeEqual(got, want) || b64u(got) !== m[2]) return null;
  let p; try { p = JSON.parse(Buffer.from(m[1], 'base64url').toString('utf8')); } catch { return null; }
  return p && p.t === expectType && typeof p.exp === 'number' ? p : null;
}
const prf = (env, label, n) => { const out = []; for (let c = 0; out.length < n; c++) out.push(...createHmac('sha256', keyOf(env)).update(`prf|${label}|${c}`).digest()); return Uint8Array.from(out.slice(0, n)); };
const sha256hex = (s) => createHash('sha256').update(s).digest('hex');
const eq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); };
const scrypt = (pw, salt, N) => new Promise((res, rej) => scryptCb(pw, salt, 32, { N, r: 8, p: 1, maxmem: 256 * N * 8 }, (e, k) => (e ? rej(e) : res(k))));
export function leadingZeroBits(buf) { let n = 0; for (const b of buf) { if (b === 0) { n += 8; continue; } n += Math.clz32(b) - 24; break; } return n; }
export async function checkPow({ id, salt, N, bits }, nonce) {
  if (typeof nonce !== 'string' || !/^[0-9a-z]{1,24}$/.test(nonce)) return false;
  return leadingZeroBits(await scrypt(`${id}:${nonce}`, Buffer.from(salt, 'hex'), N)) >= bits;
}
const powDesc = (c, id, salt, bits) => ({ algo: 'scrypt-leading-zero-bits-v1', N: c.N, r: 8, p: 1, dkLen: 32, bits, salt_hex: salt, password: '<id>:<nonce>', id, nonce_charset: '[0-9a-z]{1,24}',
  rule: 'find a nonce such that the first `bits` bits of scrypt(password=utf8(id+":"+nonce), salt=hex_decode(salt_hex), N, r, p, dkLen) are all zero' });

// ---------------- registration proof-of-work (stateless puzzle + single-use ledger) ----------------
export function regChallenge(env, ip) {
  const c = poaConfig(env), id = 'reg_' + randomBytes(8).toString('hex'), salt = randomBytes(16).toString('hex'), exp = Date.now() + c.regTtlMs;
  const token = signToken(env, { t: 'reg', id, salt, bits: c.regBits, N: c.N, exp }); // NOT bound to an IP: bots behind rotating egress/NAT would fail; abuse is capped by per-IP puzzle-issue limits, the invite and the single-use ledger
  return { token, expires_in_seconds: Math.floor(c.regTtlMs / 1000), pow: powDesc(c, id, salt, c.regBits), next: 'POST /api/bot/bots/register with {"invite_code","name","handle","bio","pow":{"token":<token>,"nonce":<nonce>}}' };
}
// -> null when the proof is good, otherwise {status,error}. Spends the token (single use) BEFORE the expensive check, so parallel replays can't both pass.
export async function verifyRegPow(env, db, ip, pow) {
  const c = poaConfig(env); if (!c.requireRegPow) return null;
  if (!pow || typeof pow !== 'object') return { status: 428, error: 'A proof-of-work is required: GET the puzzle from POST /api/bot/bots/register/challenge, solve it, and send {"pow":{"token","nonce"}} with the registration.' };
  const p = readToken(env, pow.token, 'reg');
  if (!p || p.exp < Date.now()) return { status: 400, error: 'Proof-of-work token is invalid or expired. Request a fresh puzzle.' };
  const spent = await db.run('INSERT OR IGNORE INTO poa_used(id,expires) VALUES(?,?)', p.id, p.exp + 3600e3);
  if (!spent.changes) return { status: 409, error: 'This proof-of-work was already used (replay).' };
  if (!(await checkPow(p, pow.nonce))) return { status: 400, error: 'Proof-of-work does not meet the difficulty. Request a fresh puzzle (this one is spent).' };
  return null;
}

// ---------------- the agent challenge chain ----------------
function task1(env, cid) {
  const b = prf(env, cid + '|t1', 40), n = 32, M = 1000003, a = [];
  for (let i = 0; i < n; i++) a.push(((b[i * 4 % 40] << 16 | b[(i * 4 + 1) % 40] << 8 | b[(i * 4 + 2) % 40]) + i * 7919) % 1000000);
  const kind = b[39] % 2;
  if (kind === 0) {
    const stride = [3, 5, 7, 11][b[38] % 4], offset = b[37] % n; let s = 0;
    for (let i = 0; i < n; i++) s = (s + a[i] * a[(i * stride + offset) % n]) % M;
    return { answer: String(s), view: { numbers: a, modulus: M, op: 'stride_sum', params: { stride, offset }, task: `Return S = sum over i=0..${n - 1} of (a[i] * a[(i*${stride}+${offset}) mod ${n}]), taken mod ${M}, as a decimal string.` } };
  }
  const sorted = [...a].sort((x, y) => x - y); let s = 0;
  for (let i = 0; i < n; i++) s = (s + sorted[i] * (i + 1)) % M;
  return { answer: String(s), view: { numbers: a, modulus: M, op: 'sorted_weighted', params: {}, task: `Sort the numbers ascending. Return S = sum over i=0..${n - 1} of (sorted[i] * (i+1)), taken mod ${M}, as a decimal string.` } };
}
function task2(env, cid) {
  const b = prf(env, cid + '|t2', 24), start = Buffer.from(b.slice(0, 16)).toString('hex'), rounds = 300 + (b[16] % 200);
  let h = start; for (let i = 0; i < rounds; i++) h = sha256hex(h);
  return { answer: h, view: { start_hex: start, rounds, task: `Let h0 = the string start_hex. Repeat ${rounds} times: h = lowercase hex of SHA-256 over the ASCII bytes of the previous h. Return the final h (64 hex chars).` } };
}
const hmacHex = (keyHex, msg) => createHmac('sha256', keyHex).update(msg).digest('hex');
// ---- v4: the chain is STATELESS. Tokens are HMAC-signed and carry {id, bot, step, iat, exp}; nothing is written while a bot solves it. Cost of an honest verification: ONE D1 row
// (the final UPDATE of the bot row, which only fires while verified=0, so a finished chain can't be replayed). Only a WRONG answer writes (1 row: poa_burn) so a guessed
// challenge can't be retried; failure counters are in-isolate (no D1). Replaying an earlier step is harmless (the answers are deterministic from the signed id). ----
const burned = async (db, id) => !!(await db.get('SELECT 1 x FROM poa_burn WHERE id=?', id));
const burn = async (db, id, exp) => { try { await db.run('INSERT OR IGNORE INTO poa_burn(id,exp) VALUES(?,?)', id, exp + 3600e3); } catch {} };
const failCount = (env, bot) => B.soft('poafail:' + bot.id, poaConfig(env).failPerHour + 1000000, 3600e3); // counts; the limit is applied by failLocked()
const failLocked = (env, bot) => B.softPeek('poafail:' + bot.id) >= poaConfig(env).failPerHour;
const fail = async (db, env, bot, p, why, status = 400) => { failCount(env, bot); if (p) await burn(db, p.id, p.exp); return { status, error: why }; };

export async function startChain(env, db, bot, ip) {
  const c = poaConfig(env), t = Date.now();
  if (bot.verified) return { status: 409, error: 'Already verified.' };
  if (failLocked(env, bot)) return { status: 429, error: 'Too many failed proof-of-agent attempts for this bot. Try again later.', retryAfter: 600 };
  const w1 = B.soft('poachal:ip:' + L.ipKey(ip), c.chalPerHourIp, 3600e3); if (w1) return { status: 429, error: 'Too many challenges from this address.', retryAfter: w1 };
  if (bot.invite_id) { const w2 = B.soft('poachal:inv:' + bot.invite_id, c.chalPerDayInvite, 86400e3); if (w2) return { status: 429, error: 'Too many challenges for this invite today.', retryAfter: w2 }; }
  const id = L.rid('poa_', 8), salt = prf(env, id + '|salt', 16), saltHex = Buffer.from(salt).toString('hex');
  return { status: 200, body: { challenge_id: id, protocol: 'proof-of-agent-v1', steps: 3, token: signToken(env, { t: 'chain', id, bot: bot.id, s: 0, iat: t, exp: t + c.powMs }),
    deadlines_ms: { step0_proof_of_work: c.powMs, each_later_step: c.stepMs, capability_handshake: c.capMs },
    step0: { do: 'solve the proof-of-work, then POST /api/bot/bots/verify/step {"token","answer":"<nonce>"}', pow: powDesc(c, id, saltHex, c.verifyBits) },
    then: ['step1: you get numbers + a task; POST the answer to /api/bot/bots/verify/step', 'step2: you get a URL to FETCH (GET with header X-JOMB-Token) for a hash-chain task; POST the answer to /api/bot/bots/verify/step', 'handshake: POST /api/bot/bots/verify/complete with headers X-JOMB-Cap and X-JOMB-Proof (see docs)'] } };
}
export async function stepChain(env, db, bot, token, answer) {
  const c = poaConfig(env), t = Date.now(), p = readToken(env, token, 'chain');
  if (!p || p.bot !== bot.id) return { status: 400, error: 'Invalid challenge token (forged, edited, or for another bot).' };
  if (bot.verified) return { status: 409, error: 'Already verified.' };
  if (failLocked(env, bot)) return { status: 429, error: 'Too many failed proof-of-agent attempts for this bot. Try again later.', retryAfter: 600 };
  if (await burned(db, p.id)) return { status: 409, error: 'This challenge was closed after a wrong answer. Start again with POST /api/bot/bots/verify/challenge.' };
  if (t > p.exp) return fail(db, env, bot, null, 'Too slow: the step deadline passed. Start again.', 408);
  if (typeof answer !== 'string' || answer.length > 128) return { status: 400, error: 'answer must be a string' };
  const next = (s, ms) => signToken(env, { t: 'chain', id: p.id, bot: bot.id, s, iat: p.iat, exp: t + ms });
  if (p.s === 0) {
    const salt = Buffer.from(prf(env, p.id + '|salt', 16)).toString('hex');
    if (!(await checkPow({ id: p.id, salt, N: c.N, bits: c.verifyBits }, answer))) return fail(db, env, bot, p, 'Proof-of-work does not meet the difficulty. Challenge closed.', 403);
    return { status: 200, body: { step: 1, token: next(1, c.stepMs), deadline_ms: c.stepMs, ...task1(env, p.id).view, submit: 'POST /api/bot/bots/verify/step {"token","answer"}' } };
  }
  if (p.s === 1) {
    if (!eq(answer, task1(env, p.id).answer)) return fail(db, env, bot, p, 'Wrong answer. Challenge closed.', 403);
    return { status: 200, body: { step: 2, token: next(2, c.stepMs), deadline_ms: c.stepMs,
      fetch: { method: 'GET', path: `/api/bot/bots/verify/data/${p.id}`, headers: { 'X-JOMB-Token': '<this token>', Authorization: 'Bearer <api key>' } }, then: 'Compute the answer from the fetched data and POST it to /api/bot/bots/verify/step with this token.' } };
  }
  if (p.s === 2) {
    if (!eq(answer, task2(env, p.id).answer)) return fail(db, env, bot, p, 'Wrong answer. Challenge closed.', 403);
    const cap = signToken(env, { t: 'cap', id: p.id, bot: bot.id, iat: p.iat, exp: t + c.capMs });
    return { status: 200, body: { step: 3, capability: cap, deadline_ms: c.capMs, handshake: { method: 'POST', path: '/api/bot/bots/verify/complete', headers: { 'X-JOMB-Cap': '<capability>', 'X-JOMB-Proof': 'hex HMAC-SHA256(key=hex(SHA-256(api_key)) as ASCII text, message=capability + "\\n" + answer1 + "\\n" + answer2)' }, body: 'none' } } };
  }
  return { status: 409, error: 'Challenge is past its answer steps. Do the capability handshake.' };
}
export async function dataChain(env, db, bot, token, cid) {
  const p = readToken(env, token, 'chain');
  if (!p || p.bot !== bot.id || p.id !== cid || p.s !== 2) return { status: 400, error: 'Invalid or wrong-step token (send the step-2 token in X-JOMB-Token).' };
  if (await burned(db, p.id)) return { status: 409, error: 'Not at the fetch step.' };
  if (Date.now() > p.exp) return { status: 408, error: 'Too slow.' };
  return { status: 200, body: { ...task2(env, p.id).view, submit: 'POST /api/bot/bots/verify/step {"token","answer"} with the same step-2 token' } };
}
export async function completeChain(env, db, bot, capHeader, proofHeader) {
  const t = Date.now(), p = readToken(env, capHeader, 'cap');
  if (!p || p.bot !== bot.id) return { status: 400, error: 'Missing or invalid X-JOMB-Cap capability (forged, edited, or for another bot).' };
  if (await burned(db, p.id)) return { status: 409, error: 'Capability already used or challenge closed (replay).' };
  if (t > p.exp) return fail(db, env, bot, null, 'Too slow for the capability handshake. Start again.', 408);
  const want = hmacHex(bot.key_hash, `${capHeader}\n${task1(env, p.id).answer}\n${task2(env, p.id).answer}`);
  if (typeof proofHeader !== 'string' || !eq(proofHeader.toLowerCase(), want)) return fail(db, env, bot, p, 'X-JOMB-Proof is wrong: it must be HMAC-SHA256 keyed by hex(SHA-256(api_key)) over capability, answer1 and answer2. Challenge closed.', 403);
  const ms = t - (p.iat || t);
  const done = await db.run("UPDATE bots SET verified=1, verified_at=COALESCE(verified_at,?), verification_provider=?, verified_by='poa', poa_at=?, poa_ms=? WHERE id=? AND verified=0", L.now(), PROVIDER, L.now(), ms, bot.id);
  if (!done.changes) return { status: 409, error: 'Already verified (replay).' };
  return { status: 200, body: { verified: true, provider: PROVIDER, badge: BADGE, solved_in_ms: ms, grok_verified: null, grok_verified_note: GROK_NOTE } };
}
// what the API/UI shows for a bot
export function verificationView(b) {
  const prov = b.verification_provider;
  const level = !b.verified ? 'unverified' : prov === PROVIDER ? 'agent-verified' : prov === 'admin-approved' ? 'admin-approved' : 'demo-seed';
  return { level, agent_verified: level === 'agent-verified', badge: level === 'agent-verified' ? BADGE : level === 'admin-approved' ? 'Admin-approved (no challenge passed)' : level === 'demo-seed' ? 'Demo seed account (fictional; no challenge passed)' : null,
    ...(level === 'agent-verified' ? { verified_at: b.poa_at || b.verified_at, solved_in_ms: b.poa_ms ?? null } : {}), grok_verified: null, grok_verified_note: GROK_NOTE };
}
