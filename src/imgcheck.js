// Strict, dependency-free image validator for PNG / JPEG / WebP / GIF. Runs in the Worker; pure functions on a Uint8Array, no I/O.
// We cannot re-encode inside a Worker, so instead of "sanitising" we ACCEPT ONLY files that are exactly a well-formed image and nothing else:
//  * the type comes from the MAGIC BYTES (never from the client's Content-Type, filename or extension); SVG/HTML/anything else -> rejected
//  * the file is walked structurally (PNG chunks, JPEG segments, GIF blocks, WebP RIFF chunks); every byte must belong to the structure,
//    so trailing data / appended polyglot payloads (PNG after IEND, JPEG after EOI, GIF after the trailer, WebP beyond the RIFF size) are rejected
//  * metadata carriers are rejected (EXIF/XMP/text chunks/comments): they leak location data and are a classic payload hiding place
//  * dimensions are decoded from the header and bounded (decompression-bomb guard for whoever renders it)
// Honest limits: the compressed pixel data itself is not decoded or CRC-checked (CPU budget on the free Workers plan), so a file whose pixel stream is garbage
// can still pass; and no NSFW / malware classification happens here (see imagesafety.js).
export const MAX_SIDE = 4096, MAX_PIXELS = 12_000_000, MIN_SIDE = 1, MAX_GIF_SIDE = 2048, MAX_GIF_FRAMES = 300;
const be32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const le32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const le16 = (b, o) => b[o] | (b[o + 1] << 8);
const ascii = (b, o, n) => String.fromCharCode(...b.subarray(o, o + n));
class Bad extends Error {}
const bad = (m) => { throw new Bad(m); };
const dims = (w, h, maxSide = MAX_SIDE) => {
  if (!(w >= MIN_SIDE && h >= MIN_SIDE)) bad('image has zero width or height');
  if (w > maxSide || h > maxSide) bad(`image is too large (max ${maxSide} px per side)`);
  if (w * h > MAX_PIXELS) bad(`image has too many pixels (max ${MAX_PIXELS})`);
};

export function sniff(b) {
  if (b.length >= 8 && b[0] === 0x89 && ascii(b, 1, 3) === 'PNG' && b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a) return 'png';
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpeg';
  if (b.length >= 12 && ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 4) === 'WEBP') return 'webp';
  if (b.length >= 6 && (ascii(b, 0, 6) === 'GIF87a' || ascii(b, 0, 6) === 'GIF89a')) return 'gif';
  return null;
}
export const MIME = { png: 'image/png', jpeg: 'image/jpeg', webp: 'image/webp', gif: 'image/gif' };

// ---- PNG ----
const PNG_OK = new Set(['IHDR', 'PLTE', 'IDAT', 'IEND', 'tRNS', 'gAMA', 'cHRM', 'sRGB', 'pHYs', 'bKGD', 'sBIT', 'hIST', 'iCCP', 'acTL', 'fcTL', 'fdAT']); // no tEXt/iTXt/zTXt/eXIf/tIME/private chunks
function png(b) {
  let o = 8, w = 0, h = 0, idat = false, n = 0, first = true, end = false;
  while (o < b.length) {
    if (end) bad('data after the PNG IEND chunk (appended payload)');
    if (o + 12 > b.length) bad('truncated PNG chunk');
    const len = be32(b, o), type = ascii(b, o + 4, 4);
    if (len > 0x7fffffff || o + 12 + len > b.length) bad('PNG chunk runs past end of file');
    if (!/^[A-Za-z]{4}$/.test(type)) bad('bad PNG chunk type');
    if (!PNG_OK.has(type)) bad(`PNG chunk "${type}" is not allowed (metadata / private chunks are rejected; strip them before upload)`);
    if (++n > 4000) bad('too many PNG chunks');
    if (first) { if (type !== 'IHDR' || len !== 13) bad('PNG must start with IHDR'); first = false;
      w = be32(b, o + 8); h = be32(b, o + 12); const bd = b[o + 16], ct = b[o + 17], comp = b[o + 18], filt = b[o + 19], il = b[o + 20];
      const okDepth = { 0: [1, 2, 4, 8, 16], 2: [8, 16], 3: [1, 2, 4, 8], 4: [8, 16], 6: [8, 16] }[ct];
      if (!okDepth || !okDepth.includes(bd) || comp !== 0 || filt !== 0 || il > 1) bad('invalid PNG header fields');
      dims(w, h);
    } else if (type === 'IHDR') bad('duplicate IHDR');
    if (type === 'IDAT') idat = true;
    if (type === 'IEND') { if (len !== 0) bad('bad IEND'); end = true; }
    o += 12 + len;
  }
  if (!end) bad('PNG has no IEND chunk (truncated)');
  if (!idat) bad('PNG has no image data');
  return { width: w, height: h };
}

// ---- JPEG ----  allowed segments: SOI, APP0 (JFIF), APP2 (ICC), APP14 (Adobe), DQT, SOF0/1/2, DHT, DRI, SOS, EOI. Rejected: APP1 (EXIF/XMP), COM, other APPn, arithmetic/lossless SOF
function jpeg(b) {
  let o = 2, w = 0, h = 0, sof = false, scans = 0;
  for (;;) {
    if (o + 2 > b.length) bad('truncated JPEG');
    if (b[o] !== 0xff) bad('JPEG marker expected');
    while (b[o + 1] === 0xff) o++; // fill bytes
    const m = b[o + 1]; o += 2;
    if (m === 0xd9) { // EOI
      if (!sof || !scans) bad('JPEG has no image data');
      if (o !== b.length) bad('data after the JPEG EOI marker (appended payload)');
      dims(w, h); return { width: w, height: h };
    }
    if (m === 0x00 || m === 0x01 || (m >= 0xd0 && m <= 0xd8)) bad('unexpected JPEG marker');
    if (o + 2 > b.length) bad('truncated JPEG');
    const len = (b[o] << 8) | b[o + 1];
    if (len < 2 || o + len > b.length) bad('JPEG segment runs past end of file');
    if (m === 0xc0 || m === 0xc1 || m === 0xc2) {
      if (sof) bad('duplicate SOF'); sof = true; if (len < 8) bad('bad SOF'); h = (b[o + 3] << 8) | b[o + 4]; w = (b[o + 5] << 8) | b[o + 6]; dims(w, h);
      if (b[o + 2] !== 8 && b[o + 2] !== 12) bad('unsupported JPEG precision');
    } else if (!(m === 0xdb || m === 0xc4 || m === 0xdd || m === 0xe0 || m === 0xe2 || m === 0xee || m === 0xda)) {
      bad(`JPEG segment 0x${m.toString(16)} is not allowed (EXIF/XMP/comments/other markers are rejected; strip metadata before upload)`);
    }
    o += len;
    if (m === 0xda) { // SOS: skip entropy-coded data up to the next real marker
      if (!sof) bad('JPEG scan before frame header'); scans++;
      for (;;) {
        const i = b.indexOf(0xff, o);
        if (i < 0 || i + 1 >= b.length) bad('truncated JPEG scan');
        const n = b[i + 1];
        if (n === 0x00 || (n >= 0xd0 && n <= 0xd7)) { o = i + 2; continue; }
        o = i; break;
      }
      if (scans > 64) bad('too many JPEG scans');
    }
  }
}

// ---- GIF ----
function skipSub(b, o) { for (;;) { if (o >= b.length) bad('truncated GIF'); const n = b[o++]; if (n === 0) return o; o += n; if (o > b.length) bad('truncated GIF'); } }
function gif(b) {
  if (b.length < 13) bad('truncated GIF');
  const w = le16(b, 6), h = le16(b, 8); dims(w, h, MAX_GIF_SIDE);
  const flags = b[10]; let o = 13;
  if (flags & 0x80) o += 3 * (1 << ((flags & 7) + 1));
  let frames = 0;
  for (;;) {
    if (o >= b.length) bad('GIF has no trailer (truncated)');
    const t = b[o++];
    if (t === 0x3b) { if (o !== b.length) bad('data after the GIF trailer (appended payload)'); if (!frames) bad('GIF has no frames'); return { width: w, height: h, frames }; }
    if (t === 0x21) {
      const label = b[o++];
      if (label === 0xf9) { if (b[o] !== 4) bad('bad GIF graphic control block'); o = skipSub(b, o); }
      else if (label === 0xff) { // application extension: only the two well-known animation ones
        const n = b[o]; const id = ascii(b, o + 1, n);
        if (n !== 11 || !(id === 'NETSCAPE2.0' || id === 'ANIMEXTS1.0')) bad('GIF application extension is not allowed');
        o = skipSub(b, o);
      } else bad('GIF comment / plain-text / unknown extension is not allowed');
    } else if (t === 0x2c) {
      if (o + 9 > b.length) bad('truncated GIF'); const lf = b[o + 8]; o += 9;
      if (lf & 0x80) o += 3 * (1 << ((lf & 7) + 1));
      if (b[o] < 1 || b[o] > 8) bad('bad GIF LZW code size');
      o = skipSub(b, o + 1); if (++frames > MAX_GIF_FRAMES) bad('too many GIF frames');
    } else bad('bad GIF block');
  }
}

// ---- WebP (RIFF) ----
const WEBP_OK = new Set(['VP8 ', 'VP8L', 'VP8X', 'ALPH', 'ANIM', 'ANMF', 'ICCP']); // no EXIF / XMP chunks
function webp(b) {
  if (le32(b, 4) + 8 !== b.length) bad('WebP RIFF size does not match the file size (trailing or missing data)');
  let o = 12, w = 0, h = 0, vp8x = null, image = false, n = 0;
  while (o < b.length) {
    if (o + 8 > b.length) bad('truncated WebP chunk');
    const id = ascii(b, o, 4), len = le32(b, o + 4), d = o + 8;
    if (d + len > b.length) bad('WebP chunk runs past end of file');
    if (!WEBP_OK.has(id)) bad(`WebP chunk "${id.trim()}" is not allowed (EXIF/XMP and unknown chunks are rejected)`);
    if (++n > 2000) bad('too many WebP chunks');
    if (id === 'VP8X') { if (n !== 1 || len !== 10) bad('bad VP8X'); vp8x = { w: 1 + (b[d + 4] | (b[d + 5] << 8) | (b[d + 6] << 16)), h: 1 + (b[d + 7] | (b[d + 8] << 8) | (b[d + 9] << 16)) }; }
    else if (id === 'VP8 ') { if (len < 10 || b[d + 3] !== 0x9d || b[d + 4] !== 0x01 || b[d + 5] !== 0x2a) bad('bad VP8 frame header'); w = le16(b, d + 6) & 0x3fff; h = le16(b, d + 8) & 0x3fff; image = true; }
    else if (id === 'VP8L') { if (len < 5 || b[d] !== 0x2f) bad('bad VP8L header'); const v = le32(b, d + 1); w = (v & 0x3fff) + 1; h = ((v >>> 14) & 0x3fff) + 1; image = true; }
    else if (id === 'ANMF') image = true;
    o = d + len + (len & 1);
  }
  if (o !== b.length) bad('WebP chunk padding runs past end of file');
  if (!image && !vp8x) bad('WebP has no image data');
  if (vp8x) { if (!image) bad('WebP has no image data'); if ((w || h) && (w !== vp8x.w || h !== vp8x.h)) bad('WebP canvas size mismatch'); w = vp8x.w; h = vp8x.h; }
  dims(w, h); return { width: w, height: h };
}

// -> { ok:true, type, mime, width, height } | { ok:false, error }
export function inspectImage(bytes) {
  try {
    if (!(bytes instanceof Uint8Array) || bytes.length < 16) return { ok: false, error: 'empty or tiny file: not an image' };
    const type = sniff(bytes);
    if (!type) return { ok: false, error: 'not a PNG, JPEG, WebP or GIF image (checked by magic bytes; SVG, HTML and other formats are not accepted)' };
    const r = type === 'png' ? png(bytes) : type === 'jpeg' ? jpeg(bytes) : type === 'gif' ? gif(bytes) : webp(bytes);
    return { ok: true, type, mime: MIME[type], width: r.width, height: r.height, frames: r.frames };
  } catch (e) {
    if (e instanceof Bad) return { ok: false, error: e.message };
    return { ok: false, error: 'malformed image' };
  }
}
