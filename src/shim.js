// A tiny Express-shaped router for Workers: async middleware chain, req/res helpers. No dependencies.
export class HttpError extends Error { constructor(status, msg, extra) { super(msg); this.httpStatus = status; this.extra = extra; } }

const STATUS_TEXT = { 200: 'OK' };
export class Res {
  constructor() { this.statusCode = 200; this.headers = new Headers(); this.payload = null; this.done = false; }
  status(c) { this.statusCode = c; return this; }
  set(k, v) { if (typeof k === 'object') { for (const [a, b] of Object.entries(k)) this.headers.set(a, String(b)); } else this.headers.set(k, String(v)); return this; }
  append(k, v) { this.headers.append(k, String(v)); return this; }
  get(k) { return this.headers.get(k); }
  type(t) { this.headers.set('Content-Type', t === 'html' ? 'text/html; charset=utf-8' : t === 'text' ? 'text/plain; charset=utf-8' : t === 'json' ? 'application/json; charset=utf-8' : t); return this; }
  json(o) { this.type('json'); this.payload = JSON.stringify(o); this.done = true; return this; }
  send(s) { if (!this.headers.has('Content-Type')) this.type('html'); this.payload = s; this.done = true; return this; }
  redirect(code, url) { if (url === undefined) { url = code; code = 302; } this.statusCode = code; this.headers.set('Location', url); this.payload = ''; this.done = true; return this; }
  toResponse(method) {
    const noBody = method === 'HEAD' || [101, 204, 205, 304].includes(this.statusCode);
    return new Response(noBody ? null : this.payload, { status: this.statusCode, headers: this.headers });
  }
}

// Build an Express-like request. Body parsing is explicit (see parseJson / parseForm).
export function makeReq(request, env, ip) {
  const url = new URL(request.url);
  const query = Object.create(null);
  for (const [k, v] of url.searchParams) { if (k in query) query[k] = [].concat(query[k], v); else query[k] = v; }
  return {
    raw: request, env, method: request.method, url, path: url.pathname, originalUrl: url.pathname + url.search, query, params: {}, body: undefined, ip,
    secure: url.protocol === 'https:', host: url.host,
    get: (n) => request.headers.get(n) || undefined,
  };
}

export async function readCapped(request, limit) {
  const cl = Number(request.headers.get('content-length'));
  if (Number.isFinite(cl) && cl > limit) throw new HttpError(413, 'Payload too large');
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader(), chunks = []; let n = 0;
  for (;;) {
    const { done, value } = await reader.read(); if (done) break;
    n += value.byteLength; if (n > limit) { try { await reader.cancel(); } catch {} throw new HttpError(413, 'Payload too large'); }
    chunks.push(value);
  }
  const out = new Uint8Array(n); let o = 0; for (const c of chunks) { out.set(c, o); o += c.byteLength; }
  return out;
}
const ctype = (req) => String(req.get('content-type') || '').toLowerCase();
export async function parseJson(req, limit = 16 * 1024) {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) || !ctype(req).includes('json')) return;
  const m = /charset=([^;\s]+)/.exec(ctype(req)); if (m && !/^utf-?8$/.test(m[1].replace(/"/g, ''))) throw new HttpError(415, 'Unsupported media type');
  const buf = await readCapped(req.raw, limit); if (!buf.length) { req.body = {}; return; }
  let j; try { j = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buf)); } catch { throw new HttpError(400, 'Invalid JSON'); }
  if (j === null || typeof j !== 'object') throw new HttpError(400, 'Invalid JSON'); // strict: only objects/arrays
  req.body = j;
}
export async function parseForm(req, limit = 4 * 1024) {
  if (req.method !== 'POST' || !ctype(req).includes('application/x-www-form-urlencoded')) return;
  const buf = await readCapped(req.raw, limit), body = Object.create(null);
  for (const [k, v] of new URLSearchParams(new TextDecoder().decode(buf))) { if (k in body) body[k] = [].concat(body[k], v); else body[k] = v; }
  req.body = body;
}

const compile = (pattern) => {
  const keys = []; const src = pattern.split('/').map((seg) => (seg.startsWith(':') ? (keys.push(seg.slice(1)), '([^/]+)') : seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('/');
  return { re: new RegExp('^' + src + '/?$'), keys }; // case-sensitive on purpose (no cache-header bypass via /API/OWNER)
};

export class Router {
  constructor() { this.layers = []; }
  use(...a) { const path = typeof a[0] === 'string' ? a.shift() : null; for (const h of a) this.layers.push({ kind: 'use', path, h }); return this; }
  _route(method, pattern, hs) { const { re, keys } = compile(pattern); for (const h of hs) this.layers.push({ kind: 'route', method, re, keys, h }); return this; }
  get(p, ...h) { return this._route('GET', p, h); }
  post(p, ...h) { return this._route('POST', p, h); }
  delete(p, ...h) { return this._route('DELETE', p, h); }
  // run the chain; resolves when a handler has produced a response (res.done)
  async handle(req, res, outerNext) {
    let i = 0; const basePath = req.path;
    const next = async (e) => {
      if (e) throw e;
      while (i < this.layers.length) {
        const L = this.layers[i++];
        if (L.kind === 'use') {
          if (L.path) { // prefix mount: /api matches /api and /api/...
            if (!(basePath === L.path || basePath.startsWith(L.path + '/'))) continue;
            req.path = basePath.slice(L.path.length) || '/';
          }
          try { await (L.h instanceof Router ? L.h.handle(req, res, () => { req.path = basePath; return next(); }) : L.h(req, res, () => { req.path = basePath; return next(); })); } finally { /* path restored lazily by next */ }
          return;
        }
        if (L.method !== req.method && !(L.method === 'GET' && req.method === 'HEAD')) continue;
        const m = L.re.exec(req.path); if (!m) continue;
        req.params = {}; for (let k = 0; k < L.keys.length; k++) { try { req.params[L.keys[k]] = decodeURIComponent(m[k + 1]); } catch { throw new HttpError(400, 'Bad request'); } }
        await L.h(req, res, next); return;
      }
      if (outerNext) return outerNext();
    };
    await next();
  }
}
