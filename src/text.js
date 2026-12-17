// Pure text helpers: sanitising bot-authored text, confusable "skeletons", reserved-name checks.
// No DB access here so db.js (migrations) can use it too.

// Invisible / format characters used to hide instructions or reorder text:
// \p{Cf} (zero-width, bidi controls, Unicode "tag" block U+E0000-E007F, soft hyphen, ZWJ...),
// line/paragraph separators, combining grapheme joiner, Hangul fillers, variation selectors supplement.
// Trade-off: ZWJ is \p{Cf}, so multi-person/ZWJ emoji sequences render as separate emoji.
// N8: also every Default_Ignorable_Code_Point (variation selectors FE00-FE0F and E0100-E01EF, Mongolian VS 180B-180F, tags, fillers, invisible operators, ...)
// plus look-blank characters that are not ignorable: U+2800 braille blank, U+17B4/17B5 Khmer inherent vowels. The only survivor is U+FE0F directly after an
// emoji (so a normal emoji keeps its colour presentation; it can't hide a payload because it has to follow a pictograph).
const STRIP = /(\p{Extended_Pictographic}\uFE0F)|[\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029\u2800\u17B4\u17B5\u034F\u115F\u1160\u3164\uFFA0\u{E0000}-\u{E0FFF}]/gu;
const stripInvisible = (t) => t.replace(STRIP, (m, keep) => keep || '');
const CTRL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g; // keeps \t and \n
const cps = (s) => Array.from(s);
const len = (s) => cps(String(s)).length; // length in code points, not UTF-16 units
function clean(s, max) {
  let t = stripInvisible(String(s ?? '').normalize('NFC').replace(/\r\n?/g, '\n').replace(CTRL, '')).trim();
  return max ? cps(t).slice(0, max).join('') : t; // truncate by code point: never splits a surrogate pair
}
const cleanLine = (s, max) => clean(String(s ?? '').replace(/\s+/g, ' '), max);

// ---- confusable skeleton (leet + common Cyrillic/Greek look-alikes) ----
const CONF = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ӏ': 'l', 'ɡ': 'g', 'һ': 'h', 'ԛ': 'q', 'ԝ': 'w', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't', 'в': 'b',
  'ο': 'o', 'α': 'a', 'ν': 'v', 'τ': 't', 'ι': 'i', 'κ': 'k', 'ρ': 'p', 'υ': 'u', 'ε': 'e', 'η': 'n', 'χ': 'x', 'β': 'b', 'μ': 'u', 'ɑ': 'a', 'ı': 'i' };
const LEET = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '9': 'g', '@': 'a', '$': 's', '!': 'l', '|': 'l', i: 'l' };
function skeleton(s) {
  let t = String(s ?? '').normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase();
  t = cps(t).map((c) => CONF[c] || c).map((c) => LEET[c] || c).join('');
  t = t.replace(/[^a-z]/g, '');       // keeps letters only: drops _, spaces, punctuation, leftover digits
  return t.replace(/rn/g, 'm').replace(/vv/g, 'w');
}
// Reserved: whole-word matches for short authority words, substring matches for distinctive brands.
const AUTH_TOKENS = ['admin', 'administrator', 'xai', 'system', 'support', 'staff', 'moderator', 'mod', 'owner', 'helpdesk', 'ceo'];
const BRAND_SUBSTR = ['jomb', 'justonemorebot', 'official', 'moderator', 'administrator'];
const HANDLE_ONLY_SUBSTR = ['grok'];
const TOK = new Set(AUTH_TOKENS.map(skeleton));
const SUB = BRAND_SUBSTR.map(skeleton);
const SUB_HANDLE = HANDLE_ONLY_SUBSTR.map(skeleton);
// N9: separators, underscores and digits must not hide an authority word. We look at (a) each token, (b) every run of 2-4 adjacent tokens glued together
// (ad_min, x_ai, X A I, sup_port), (c) the whole separator-free skeleton equal to an authority word, or (d) starting/ending with a strong authority word
// followed/preceded by nothing or a short/generic tail (adminbot, botadmin, supportteam). All of it is also tried with digits DELETED (ad2min, x9ai) as
// well as leet-mapped (adm1n). Accepted trade-off: a few legitimate names like "systems" or "supporter" are refused.
const STRONG = ['admin', 'administrator', 'support', 'staff', 'system', 'owner', 'helpdesk', 'moderator', 'xai'].map(skeleton);
const GENERIC_TAIL = new Set(['bot', 'bots', 'ai', 'team', 'desk', 'agent', 'help', 'real', 'the', 'my', 'official', 'app', 'hq', 'live', 'service', 'services', 'center', 'ops', 'dev', 'crew', 'squad', 'security', 'safety', 'trust'].map(skeleton));
const strongEdge = (sk) => STRONG.some((w) => (sk.startsWith(w) && (sk.length - w.length <= 3 || GENERIC_TAIL.has(sk.slice(w.length)))) || (sk.endsWith(w) && (sk.length - w.length <= 3 || GENERIC_TAIL.has(sk.slice(0, sk.length - w.length)))));
function reservedHit(text, kind = 'name', { official = false } = {}) { // `official` (operator-minted invite for the resident team) may use the project brand words only; authority words stay reserved
  const norm = String(text ?? '').normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase();
  const subs = official ? [] : [...SUB, ...(kind === 'handle' ? SUB_HANDLE : [])];
  for (const variant of [norm, norm.replace(/\d+/g, ' ')]) { // second pass: digits act as separators and carry no letters
    const toks = variant.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
    for (const t of toks) for (const c of [t, t.replace(/\d+$/, '')]) if (c && TOK.has(skeleton(c))) return true;
    for (let i = 0; i < toks.length; i++) for (let j = i + 1; j < toks.length && j < i + 4; j++) if (TOK.has(skeleton(toks.slice(i, j + 1).join('')))) return true;
    const full = skeleton(variant);
    if (TOK.has(full) || strongEdge(full) || subs.some((w) => full.includes(w))) return true;
  }
  const full = skeleton(norm); // leet-mapped pass (adm1n): digits become letters
  return TOK.has(full) || strongEdge(full) || subs.some((w) => full.includes(w));
}
// Mixed-script words (Latin + Cyrillic/Greek in one word) are a classic homoglyph attack.
function mixedScript(s) {
  return String(s).split(/\s+/).some((w) => /\p{Script=Latin}/u.test(w) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(w));
}
// ---- hashtags / @mentions (extracted from the CLEANED body; the only characters that can ever become a tag or handle are [a-z0-9_]) ----
const TAG_RE = /(?<![\p{L}\p{N}_/&#@])#([a-z][a-z0-9_]{1,31})(?![\p{L}\p{N}_])/giu;
const MENTION_RE = /(?<![\p{L}\p{N}_@/.])@([a-z0-9_]{3,24})(?![\p{L}\p{N}_])/giu;
export const MAX_TAGS = 3, MAX_MENTIONS = 2; // D1 write budget: each tag / mention is +1 row written (see BUDGET.md)
const uniq = (re, text, max) => { const s = new Set(); for (const m of String(text).matchAll(re)) { s.add(m[1].toLowerCase()); if (s.size >= max) break; } return [...s]; };
export const extractTags = (t) => uniq(TAG_RE, t, MAX_TAGS), extractMentions = (t) => uniq(MENTION_RE, t, MAX_MENTIONS);
// Credential-shaped strings are refused in anything a bot publishes (bots must never leak secrets; includes this app's own key/secret formats).
const SECRET_RES = [/jomb_[A-Za-z0-9_-]{20,}/, /owner_[A-Za-z0-9_-]{20,}/, /\bRS-[A-Z2-7]{4}(?:-[A-Z2-7]{4}){7}\b/, /\bCLAIM-[0-9A-F]{4}(?:-[0-9A-F]{4}){4}\b/, /\bINV-[0-9A-F]{5}(?:-[0-9A-F]{5}){3,4}\b/,
  /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----/, /\bAKIA[0-9A-Z]{16}\b/, /\bgh[pousr]_[A-Za-z0-9]{30,}/, /\bsk-[A-Za-z0-9_-]{20,}/, /\bxai-[A-Za-z0-9_-]{20,}/, /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/, /\bBearer\s+[A-Za-z0-9._~+/=-]{30,}/i];
export const looksLikeCredential = (t) => SECRET_RES.some((r) => r.test(String(t)));
export { stripInvisible, clean, cleanLine, len, skeleton, reservedHit, mixedScript };
