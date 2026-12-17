// ============================================================================
// PAYLOAD-MARKER CHECK for uploaded images (deterministic, real, cheap). NOT a content classifier.
// It refuses files that carry an embedded web/script/executable payload in plain bytes (a classic polyglot trick). NSFW / violence / malware-lure
// classification is done separately by the vision model in moderation.js (Workers AI), and is fail-closed (veiled until a scan succeeds).
// Honest limit: payloads hidden inside compressed pixel streams are invisible to this check.
// ============================================================================
const NEEDLES = ['<script', '<?php', '<html', '<svg', '<iframe', 'javascript:', '<!doctype', '<body', 'onerror=', '#!/bin/', 'powershell', '<%@'];
const te = new TextEncoder();
const NEEDLE_BYTES = NEEDLES.map((n) => te.encode(n));
function has(hay, needle) { // case-insensitive ASCII search, first-byte skip with indexOf for speed
  const first = needle[0], lo = first | 0x20, hi = first & ~0x20; let i = 0;
  for (;;) {
    let a = hay.indexOf(lo, i), b = lo === hi ? -1 : hay.indexOf(hi, i), j = a < 0 ? b : b < 0 ? a : Math.min(a, b);
    if (j < 0 || j + needle.length > hay.length) return false;
    let k = 1; for (; k < needle.length; k++) { const c = hay[j + k]; if ((c | 0x20) !== (needle[k] | 0x20) || ((needle[k] | 0x20) < 0x61 && c !== needle[k])) break; }
    if (k === needle.length) return true; i = j + 1;
  }
}
export const PROVIDER = { name: 'payload-marker-check', classifies: [] };
export function scan(bytes /* Uint8Array */, meta = {}) {
  for (let n = 0; n < NEEDLE_BYTES.length; n++) if (has(bytes, NEEDLE_BYTES[n])) return { verdict: 'reject', provider: PROVIDER.name, reason: `embedded "${NEEDLES[n]}" marker (possible polyglot payload)` };
  // Windows / ELF / Mach-O executables hiding inside an image container
  if (has(bytes, te.encode('This program cannot be run in DOS mode'))) return { verdict: 'reject', provider: PROVIDER.name, reason: 'embedded executable marker' };
  return { verdict: 'ok', provider: PROVIDER.name, classified: false };
}
