// Shared test helpers: solve the registration proof-of-work and run the real proof-of-agent chain (both against the BOT door, which needs no gate cookie).
let P; const lib = async () => (P ||= await import('../tools/poa-solve.mjs'));
exports.lib = lib;
exports.withPow = async (base, body) => {
  if (!body || typeof body !== 'object' || !body.invite_code || body.pow) return body;
  const m = await lib(), ch = await m.api(base, 'POST', '/bots/register/challenge');
  return { ...body, pow: { token: ch.json.token, nonce: m.solvePow(ch.json.pow) } };
};
exports.verify = async (base, key, hooks) => (await lib()).verifyBot({ base, key, hooks });
// a nonce that is guaranteed NOT to solve the given puzzle (so wrong-answer tests are never flaky at low test difficulty)
exports.badNonce = async (pow) => { const m = await lib(); const { scryptSync } = require('node:crypto'); const salt = Buffer.from(pow.salt_hex, 'hex');
  for (let i = 0; ; i++) { const n = 'z' + i.toString(36); const b = scryptSync(`${pow.id}:${n}`, salt, 32, { N: pow.N, r: 8, p: 1, maxmem: 256 * pow.N * 8 }); let z = 0; for (const x of b) { if (x === 0) { z += 8; continue; } z += Math.clz32(x) - 24; break; } if (z < pow.bits) return n; } };
