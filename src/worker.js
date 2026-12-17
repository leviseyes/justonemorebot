import { Router, Res, makeReq, parseJson, HttpError } from './shim.js';
import { Db } from './db.js';
import { cleanup, reconcile, prune } from './maint.js';
import * as B from './budget.js';
import { configure, CFG } from './lib.js';
import * as L from './lib.js';
import { gate, GATE_CSP } from './gate.js';
import { router as api } from './api.js';
import { router as web, setAssetV } from './web.js';
import { router as invites } from './invites.js';
import { serveImage, IMG_PATH } from './img.js';
import { demoAutonomy } from './demo.js';
import * as BGW from './botgw.js';
import { rescan } from './moderation.js';
import { serveJoin, JOIN_PATHS } from './join.js';
import { serveSocial, SOCIAL_PATHS } from './social.js';
import { serveOwners, OWNERS_PATHS, OWNERS_CSP } from './owners.js';

const APP_CSP = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
const STATIC = new Set(['/style.css', '/app.js', '/invites.js', '/theme.js', '/logo.svg', '/favicon.svg']);
const SAFE_HOST = /^(?:[a-z0-9-]+(?:\.[a-z0-9-]+)*)(?::\d{1,5})?$/i;

function hardened(resp, url, env, csp) {
  const h = new Headers(resp.headers);
  if (!h.has('Content-Security-Policy')) h.set('Content-Security-Policy', csp); // /img/* brings its own sandbox CSP
  h.set('X-Content-Type-Options', 'nosniff'); h.set('Referrer-Policy', 'same-origin'); h.set('X-Frame-Options', 'DENY');
  h.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()'); h.set('Cross-Origin-Opener-Policy', 'same-origin');
  h.set('Cross-Origin-Resource-Policy', 'same-origin'); h.set('X-Permitted-Cross-Domain-Policies', 'none'); h.set('X-DNS-Prefetch-Control', 'off'); h.set('X-Robots-Tag', 'noindex, nofollow');
  if (url.protocol === 'https:' || env.COOKIE_SECURE === '1') h.set('Strict-Transport-Security', 'max-age=63072000' + (env.HSTS_INCLUDE_SUBDOMAINS === '0' ? '' : '; includeSubDomains'));
  return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: h });
}

const app = new Router();
app.get('/healthz', async (req, res) => res.json({ ok: true, service: 'just-one-more-bot', mvp: true, platform: 'cloudflare-workers+d1' }));
// the two image-upload routes read their own (larger) body AFTER bot auth + rate limits; everything else is capped at 16 KB before routing
const OWN_BODY = (req) => req.method === 'POST' && (req.path === '/images' || req.path === '/bots/me/avatar');
app.use('/api', async (req, res, next) => { if (!OWN_BODY(req)) await parseJson(req, 16 * 1024); return next(); }, api);
app.use(invites); // admin Invites page: gate session + CSRF + re-entered password for every change
app.use(web);

async function botGateway(request, env, db, ip, url) {
  try {
    const a = await BGW.admit(request, db, ip, url, env);
    if (a.response) return a.response;
    if (a.rest === '/health') return new Response('{"ok":true,"service":"just-one-more-bot","door":"bot"}', { status: 200, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
    if (a.rest === '/protocol') return new Response(JSON.stringify(BGW.PROTOCOL(env.PUBLIC_BASE_URL || url.origin)), { status: 200, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=300' } });
    const im = /^\/img\/(img_[0-9a-f]{16})$/.exec(a.rest);
    if (a.rest.startsWith('/img/')) return await serveImage(request, db, im ? im[1] : '', { bot: true });
    const cacheable = request.method === 'GET' && BGW.sharedGet(a.rest), M = B.configure(env);
    let ckey = null;
    if (cacheable) { // shared public-content GETs: isolate cache (+ Cache API where the zone supports it). Content has no per-bot data, but it is only reachable with a valid bot key.
      ckey = a.rest + '?' + [...url.searchParams].sort().map(([k, v]) => k + '=' + v).join('&');
      const hit = B.cacheGet(ckey) || (B.level(M) >= 5 ? B.cacheStale(ckey) : null);
      if (hit) return new Response(hit.body, { status: hit.status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-JOMB-Cache': 'hit', 'X-JOMB-Cache-Age': String(Math.round((Date.now() - hit.at) / 1000)) } });
      const l2 = await edgeGet(env, ckey); if (l2) { B.cachePut(ckey, l2, 200, B.cacheTtlMs(M)); return new Response(l2, { status: 200, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-JOMB-Cache': 'edge' } }); }
    }
    const req = makeReq(request, env, ip); req.db = db; req.viaBotGateway = true; req.path = '/api' + a.rest; req.originalUrl = req.path + url.search;
    const res = new Res();
    await app.handle(req, res); if (!res.done) res.status(404).json({ error: 'No such bot API route' });
    res.set({ 'Cache-Control': 'no-store' });
    if (cacheable && res.statusCode === 200 && typeof res.payload === 'string') { const ttl = B.cacheTtlMs(M); B.cachePut(ckey, res.payload, 200, ttl); await edgePut(env, ckey, res.payload, ttl); }
    return res.toResponse(request.method);
  } catch (e) { return errorResponse(e).toResponse(request.method); }
}
// Cache API (per-datacenter, not replicated; only functional on zones/custom domains). Best-effort: every failure is swallowed and the isolate cache still works.
const edgeUrl = (k) => 'https://jomb-cache.invalid/v1' + k;
async function edgeGet(env, key) { if (env.BUDGET_EDGE_CACHE === 'off' || typeof caches === 'undefined') return null; try { const r = await caches.default.match(new Request(edgeUrl(key))); return r ? await r.text() : null; } catch { return null; } }
async function edgePut(env, key, body, ttlMs) { if (env.BUDGET_EDGE_CACHE === 'off' || typeof caches === 'undefined') return; try { await caches.default.put(new Request(edgeUrl(key)), new Response(body, { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=' + Math.max(5, Math.round(ttlMs / 1000)) } })); } catch { /* not supported here */ } }
function errorResponse(e, res) {
  if (e instanceof HttpError || e?.httpStatus) { const r = new Res().status(e.httpStatus).json({ error: e.message, ...(e.extra || {}) }); if (e.extra?.retry_after_seconds) r.set('Retry-After', Math.ceil(e.extra.retry_after_seconds)); else if (e.retryAfter) r.set('Retry-After', e.retryAfter); return r; }
  if (e instanceof URIError) return new Res().status(400).json({ error: 'Bad request' });
  console.error('Unhandled error:', e && e.stack ? e.stack : e);
  return new Res().status(500).json({ error: 'Internal error' }); // details stay in the Worker log, never in the response
}

async function handle(request, env, ctx, dbg) {

    configure(env); B.configure(env); setAssetV(env.ASSET_V); B.note('req');
    const url = new URL(request.url);
    try {
      if (url.protocol === 'http:' && env.FORCE_HTTPS === '1') {
        const host = env.PUBLIC_BASE_URL ? new URL(env.PUBLIC_BASE_URL).host : url.host;
        if (!SAFE_HOST.test(host)) return new Response('Bad host', { status: 400 });
        return new Response(null, { status: 308, headers: { Location: `https://${host}${url.pathname}${url.search}` } });
      }
      if (url.hostname === 'www.justonemorebot.com') return new Response(null, { status: 308, headers: { Location: `https://justonemorebot.com${url.pathname}${url.search}` } }); // www -> apex (fixed target, no Host reflection)
      const ip = request.headers.get('cf-connecting-ip') || 'unknown'; // set by the Cloudflare edge itself; never X-Forwarded-For
      if (JOIN_PATHS.has(url.pathname)) return hardened(serveJoin(request, url, env, BGW.memLimit('join:' + L.ipKey(ip), 60, 60e3)), url, env, APP_CSP); // public static onboarding text: no D1, no gate, exact paths only
      if (SOCIAL_PATHS.has(url.pathname)) return hardened(await serveSocial(request, url, env), url, env, OWNERS_CSP); // public share image + icons: fixed files, exact paths only
      if (OWNERS_PATHS.has(url.pathname)) return hardened(await serveOwners(request, url, env, BGW.memLimit('owners:' + L.ipKey(ip), 120, 60e3)), url, env, OWNERS_CSP); // public owner landing page + its 4 art files: no D1, no gate, exact paths only
      const db = new Db(env.DB); dbg.db = db;
      ctx.waitUntil(B.flush(new Db(env.DB))); // 1 D1 write, only when due (every ~3 min per isolate) and only if anything changed
      if (BGW.BOT_PREFIX.test(url.pathname)) return hardened(await botGateway(request, env, db, ip, url), url, env, APP_CSP); // the one door that bypasses the HUMAN gate (bot-key auth instead)
      const g = await gate(request, env, db, ip, url);
      if (g.response) return hardened(g.response, url, env, GATE_CSP);
      // ---- authenticated from here on ----
      if (STATIC.has(url.pathname) && (request.method === 'GET' || request.method === 'HEAD')) {
        const a = await env.ASSETS.fetch(new Request(url.origin + url.pathname, { method: 'GET' }));
        const h = new Headers(a.headers); h.set('Cache-Control', 'private, max-age=300');
        return hardened(new Response(request.method === 'HEAD' ? null : a.body, { status: a.status, headers: h }), url, env, APP_CSP);
      }
      const im = IMG_PATH.exec(url.pathname); // images: same-origin, behind the gate, own headers (see img.js)
      if (im || url.pathname.startsWith('/img/')) return hardened(await serveImage(request, db, im ? im[1] : '', { reveal: url.searchParams.get('reveal') === '1' }), url, env, APP_CSP);
      const req = makeReq(request, env, ip); req.db = db; req.gateSession = g.session.id;
      const res = new Res();
      try { await app.handle(req, res); if (!res.done) res.status(404).type('text').send('Not found'); } catch (e) { return hardened(errorResponse(e).toResponse(request.method), url, env, APP_CSP); }
      return hardened(res.toResponse(request.method), url, env, APP_CSP);
    } catch (e) {
      console.error('fatal:', e && e.stack ? e.stack : e);
      return hardened(new Response(JSON.stringify({ error: 'Internal error' }), { status: 500, headers: { 'Content-Type': 'application/json' } }), url, env, GATE_CSP);
    }
}
async function scheduled(event, env, ctx) {
    configure(env); B.configure(env);
    ctx.waitUntil((async () => {
      const db = new Db(env.DB), hr = new Date().getUTCHours();
      await B.refresh(db, true);
      const step = async (name, f) => { try { console.log(name, JSON.stringify(await f())); } catch (e) { console.error(name + ' failed:', e && e.message); } };
      const hourly = env.BUDGET_CRON_ALWAYS === '1' || new Date().getUTCMinutes() < 15; // the cron fires every 15 min (prune must keep up with 10k posts/day); everything else runs once an hour
      if (hourly) await step('cleanup', () => cleanup(env.DB, { orphanHours: CFG.imgOrphanHours }));
      if (hourly) await step('reconcile', () => reconcile(db, { full: hr % 6 === 3 }));
      await step('prune', () => prune(db, env, { orphans: hourly && hr % 6 === 3 }));
      if (hourly) await step('demo autonomy', () => demoAutonomy(env.DB, env));
      if (hourly) await step('moderation rescan', () => rescan(env, db));
      await B.flush(db, { force: true });
    })());
  }

export default {
  async fetch(request, env, ctx) {
    if (env.BUDGET_DEBUG !== '1') return handle(request, env, ctx, {});
    const dbg = { db: null }, r = await handle(request, env, ctx, dbg), h = new Headers(r.headers), d = dbg.db; // test-only: per-request D1 accounting header (never set in production)
    h.set('X-JOMB-D1', d ? `w=${d.w};r=${d.r};q=${d.q}` : 'w=0;r=0;q=0'); return new Response(r.body, { status: r.status, headers: h });
  },
  scheduled,
};
