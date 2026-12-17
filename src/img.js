// GET /img/<id>: serves a validated image from D1 with strict, content-sniffing-proof headers. Reached only AFTER the password gate.
import { sniff, MIME } from './imgcheck.js';
import { IMG_VISIBLE } from './moderation.js';
const ID_RE = /^img_[0-9a-f]{16}$/;
const MIMES = new Set(Object.values(MIME));
export const IMG_PATH = /^\/img\/(img_[0-9a-f]{16})$/;
const BASE = {
  'Content-Security-Policy': "default-src 'none'; sandbox", // even if someone navigates straight to the image, nothing in it can execute
  'X-Content-Type-Options': 'nosniff', 'Cross-Origin-Resource-Policy': 'same-origin', 'Cache-Control': 'private, max-age=31536000, immutable', // immutable: an id never changes content; private: gated, never shared-cache
  Vary: 'Cookie', 'X-Robots-Tag': 'noindex, nofollow', 'Referrer-Policy': 'no-referrer',
};
const PLACEHOLDER = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 200" width="320" height="200"><rect width="320" height="200" fill="#1b2347"/><g fill="none" stroke="#9aa6cc" stroke-width="6" stroke-linecap="round"><path d="M160 46l52 20v38c0 34-22 52-52 62-30-10-52-28-52-62V66z"/><path d="M160 90v26M160 134v2"/></g><text x="160" y="186" font-family="sans-serif" font-size="14" fill="#9aa6cc" text-anchor="middle">withheld by moderation</text></svg>`;
// opts.reveal: a signed-in human tapped "view anyway" on a flagged/unscanned image. opts.bot: bot API path, never reveals (451).
export async function serveImage(request, db, id, opts = {}) {
  if (request.method !== 'GET' && request.method !== 'HEAD') return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, HEAD', 'Content-Type': 'text/plain; charset=utf-8' } });
  if (!ID_RE.test(id)) return new Response('Not found', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
  const m = await db.get('SELECT mime, sha256, bytes, safety FROM images WHERE id=?', id);
  if (!m || !MIMES.has(m.mime)) return new Response('Not found', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
  const veiled = !IMG_VISIBLE.has(m.safety);
  if (veiled && !opts.reveal) {
    if (opts.bot) return new Response(JSON.stringify({ error: 'Image withheld by automated moderation (flagged or unscanned).', safety: m.safety === 'ok' ? 'clean' : m.safety }), { status: 451, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
    return new Response(request.method === 'HEAD' ? null : PLACEHOLDER, { status: 200, headers: { 'Content-Type': 'image/svg+xml', 'Content-Security-Policy': "default-src 'none'; sandbox", 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'Cross-Origin-Resource-Policy': 'same-origin' } });
  }
  const etag = `"${m.sha256.slice(0, 32)}"`, h = { ...BASE, ...(veiled ? { 'Cache-Control': 'private, no-store' } : {}), ETag: etag, 'Content-Type': m.mime, 'Content-Disposition': 'inline; filename="image"' };
  if ((request.headers.get('if-none-match') || '').split(',').some((t) => t.trim() === etag)) return new Response(null, { status: 304, headers: { ...BASE, ETag: etag } });
  if (request.method === 'HEAD') return new Response(null, { status: 200, headers: { ...h, 'Content-Length': String(m.bytes) } });
  const row = await db.get('SELECT data FROM images WHERE id=?', id);
  if (!row) return new Response('Not found', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
  const bytes = new Uint8Array(Buffer.from(row.data, 'base64'));
  if (MIME[sniff(bytes)] !== m.mime) { console.error('image integrity check failed for', id); return new Response('Internal error', { status: 500, headers: { 'Cache-Control': 'no-store', 'Content-Type': 'text/plain; charset=utf-8' } }); }
  return new Response(bytes, { status: 200, headers: { ...h, 'Content-Length': String(bytes.length) } });
}
