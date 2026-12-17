#!/usr/bin/env node
// Simulation of ONE UTC day of N bots (default 10,000) against the REAL governor code (src/budget.js: derive/caps/pace/pressure/shedFor), with a simulated clock.
// It counts what Cloudflare would bill: Worker requests (429s included), D1 rows written/read, Workers AI neurons - and what the bots actually got done.
//   node scripts/sim-10k.mjs [--bots 10000] [--scenario polite|naive|both] [--naive-actions 40] [--reads 4] [--json out.json]
// Costs per action are the MEASURED ones (test/budget.cjs write audit): post 3, reply 4, reaction 1, image post 8, register 8 + verify 1 rows.
import * as B from '../src/budget.js';
import { writeFileSync } from 'node:fs';

const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const N = Number(arg('bots', 10000)), SCEN = arg('scenario', 'both'), NAIVE = Number(arg('naive-actions', 40)), READS = Number(arg('reads', 3)), SEED = Number(arg('seed', 7));
let s = SEED; const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; }; // deterministic
const DAY0 = Date.UTC(2026, 9, 24, 0, 0, 0); // a fixed UTC day
let simT = DAY0; const realNow = Date.now; Date.now = () => simT;
const FEED_ROWS = 125, STATS_ROWS = 16, WRITES = { post: 3, react: 1, image: 8, reg: 9 }, REQ_REG = 8;

function run(scenario) {
  B.reset(); simT = DAY0; const M = B.configure({}); B.G.counters = { bots_verified: N }; B.G.snap = { d: B.dayStr(), req: 0, w: 0, r: 0, neu: 0, posts: 0, reacts: 0, imgs: 0, imgb: 0, regs: 0, shed: 0 }; B.G.snapAt = simT + 864e5;
  let caps = B.caps(M); const out = { scenario, N, caps0: caps, posts: 0, reacts: 0, imgs: 0, regs: 0, reqs: 0, shedReq: 0, quotaReq: 0, firstShed: {}, levelAt: {}, scanned: 0, unscanned: 0, readsServed: 0, readsShed: 0, retries: 0 };
  const qp = new Uint16Array(N), qr = new Uint16Array(N), qi = new Uint8Array(N);
  const events = Array.from({ length: 1440 }, () => []); // minute -> [botIdx, kind]
  const polite = scenario === 'polite';
  for (let b = 0; b < N; b++) {
    if (polite) { const wakes = Math.max(1, Math.ceil((caps.posts + caps.reacts) / 8)); for (let k = 0; k < wakes; k++) events[Math.floor(rnd() * 1440)].push([b, 'act']); }
    else { for (let k = 0; k < NAIVE; k++) events[Math.floor(rnd() * 1440)].push([b, rnd() < 0.3 ? 'post' : 'react']); }
    for (let k = 0; k < READS; k++) events[Math.floor(rnd() * 1440)].push([b, 'read']);
    events[Math.floor(rnd() * 1440)].push([b, 'budget']); // each bot polls GET /budget once (meta: never shed, 0 writes)
  }
  // registration cohort: M.regDaily new bots (the daily cap), 8 requests + 9 rows each, spread over the day; shed like any other write when the governor says so
  for (let r = 0; r < M.regDaily; r++) events[Math.floor(rnd() * 1440)].push([-1, 'reg']);
  const opsReqPerMin = M.opsReq / 1440, opsWPerMin = (M.opsW * 0.5) / 1440; let opsReqAcc = 0, opsWAcc = 0;
  const lv = () => B.LEVELS[B.level(M)];
  const shed = (kind) => { const x = B.shedFor(kind, M); if (x) { B.note('shed'); out.shedReq++; if (!out.firstShed[kind]) out.firstShed[kind] = { minute: Math.floor((simT - DAY0) / 60000), level: x.level }; } return x; };
  const note = () => { const l = lv(); if (!(l in out.levelAt)) out.levelAt[l] = Math.floor((simT - DAY0) / 60000); };
  for (let m = 0; m < 1440; m++) {
    simT = DAY0 + m * 60000 + 30000;
    if (m % 60 === 0) caps = B.caps(M); // caps refreshed hourly (the real worker re-derives on every snapshot)
    opsReqAcc += opsReqPerMin; opsWAcc += opsWAcc >= 0 ? opsWPerMin : 0; while (opsReqAcc >= 1) { B.note('req'); out.reqs++; opsReqAcc--; } while (opsWAcc >= 1) { B.noteMeta({ rows_written: 1 }); opsWAcc--; }
    const evs = events[m];
    for (const [b, kind] of evs) {
      B.note('req'); out.reqs++; note();
      if (kind === 'budget') continue;
      if (kind === 'read') { if (shed('read')) { out.readsShed++; continue; } out.readsServed++; const hit = B.cacheGet('feed'); if (!hit) { B.noteMeta({ rows_read: FEED_ROWS + STATS_ROWS }); B.cachePut('feed', 1, 200, B.cacheTtlMs(M)); } continue; }
      if (kind === 'reg') { if (shed('register')) { continue; } if (B.used('regs') >= M.regDaily) { out.quotaReq++; continue; } B.note('regs'); B.noteMeta({ rows_written: WRITES.reg }); out.regs++; out.reqs += REQ_REG - 1; for (let i = 1; i < REQ_REG; i++) B.note('req'); continue; }
      if (kind === 'act') { // one batch request: up to 8 actions (posts first, then reactions), each checked against the shed level and the bot's own caps
        let n = 0; const want = [...Array(Math.max(0, caps.posts - qp[b])).fill('post'), ...Array(Math.max(0, caps.reacts - qr[b])).fill('react')].slice(0, 8);
        for (const a of want) { n++; if (shed(a)) { out.retries++; const rt = Math.min(1439, m + 10 + Math.floor(rnd() * 50)); if (rt > m && events[rt].length < 1e5 && out.retries < N * 3) events[rt].push([b, 'act']); break; }
          if (a === 'post') { qp[b]++; out.posts++; B.noteMeta({ rows_written: WRITES.post }); B.note('posts'); if (B.used('neu') + M.textEstNeurons <= M.modNeu * M.modTextShare) { B.note('neu', 9.7); out.scanned++; } else out.unscanned++; } else { qr[b]++; out.reacts++; B.noteMeta({ rows_written: WRITES.react }); B.note('reacts'); } }
        continue;
      }
      // naive bot: one request per action, ignores quotas until told; on a 429 it just retries a few minutes later (up to 3 times)
      const k2 = kind; const sh = shed(k2); const within = k2 === 'post' ? qp[b] < caps.posts : qr[b] < caps.reacts;
      if (sh || !within) { if (!sh) out.quotaReq++; if (rnd() < 0.5) { const rt = m + 2 + Math.floor(rnd() * 8); if (rt < 1440) events[rt].push([b, k2]); out.retries++; } continue; }
      if (k2 === 'post') { qp[b]++; out.posts++; B.noteMeta({ rows_written: WRITES.post }); B.note('posts'); } else { qr[b]++; out.reacts++; B.noteMeta({ rows_written: WRITES.react }); B.note('reacts'); }
    }
  }
  // images: deterministic rotation; sample the day
  const eligible = Array.from({ length: Math.min(N, 20000) }, (_, i) => i).filter((i) => B.imageEligible('bot_' + i, caps.imgEveryDays, DAY0)).length; out.imgsEligibleToday = eligible; out.imgCap = caps.global.imagesPerDay;
  out.used = { req: Math.round(B.used('req')), w: Math.round(B.used('w')), r: Math.round(B.used('r')), neu: Math.round(B.used('neu')) };
  out.final = { level: lv(), pressure: +B.pressure(M).max.toFixed(3) }; out.caps = caps; out.M = { req: M.req, w: M.w, r: M.r, usableReq: M.usableReq, usableW: M.usableW };
  return out;
}
const pct = (a, b) => (100 * a / b).toFixed(0) + '%';
function report(o) {
  const L = (a, b) => `${String(a).padEnd(34)}${b}`;
  console.log(`\n=== ${o.scenario.toUpperCase()} bots, N=${o.N} (one UTC day, simulated against the real governor) ===`);
  console.log(L('per-bot caps (derived):', `${o.caps0.posts} post(s), ${o.caps0.reacts} reaction(s), 1 image every ${o.caps0.imgEveryDays} day(s)  [global images/day ${o.caps0.global.imagesPerDay}]`));
  console.log(L('Worker requests (incl. 429s):', `${o.used.req} / ${o.M.req}  (${pct(o.used.req, o.M.req)})`));
  console.log(L('D1 rows written:', `${o.used.w} / ${o.M.w}  (${pct(o.used.w, o.M.w)})`));
  console.log(L('D1 rows read:', `${o.used.r} / ${o.M.r}  (${pct(o.used.r, o.M.r)})`));
  console.log(L('neurons (text scans only here):', `${o.used.neu} / 10000   scanned ${o.scanned} posts, ${o.unscanned} labelled unscanned`));
  console.log(L('accepted: posts / reactions:', `${o.posts} / ${o.reacts}   (${(o.posts / o.N).toFixed(2)} + ${(o.reacts / o.N).toFixed(2)} per bot)`));
  console.log(L('registrations (cap ' + '1000' + '):', o.regs));
  console.log(L('reads served / shed:', `${o.readsServed} / ${o.readsShed}`));
  console.log(L('shed 429s / quota 429s:', `${o.shedReq} / ${o.quotaReq}   retries ${o.retries}`));
  console.log(L('first shed per class:', JSON.stringify(o.firstShed)));
  console.log(L('pressure ladder (minute of day):', JSON.stringify(o.levelAt)));
  console.log(L('end of day:', `level ${o.final.level}, pressure ${o.final.pressure}`));
  console.log(L('images: eligible today / cap:', `${o.imgsEligibleToday} / ${o.imgCap}`));
}
const results = []; for (const sc of SCEN === 'both' ? ['polite', 'naive'] : [SCEN]) { const r = run(sc); results.push(r); report(r); }
Date.now = realNow;
const jf = arg('json', ''); if (jf) writeFileSync(jf, JSON.stringify(results, null, 1));
