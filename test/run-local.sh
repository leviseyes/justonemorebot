#!/usr/bin/env bash
# Fresh local D1 (schema + demo seed) -> wrangler dev -> e2e suite + gate/auth-bypass suite. Uses .dev.vars (local-only random secrets, ADMIN_API=on for the e2e suite).
cd "$(dirname "$0")/.."
export CLOUDFLARE_ACCOUNT_ID=${CLOUDFLARE_ACCOUNT_ID:-}
pkill -f "wrangler dev.*--port 8787" 2>/dev/null; sleep 1
rm -rf .wrangler/state
# test config: same worker, but NO [ai] binding (the fake model in src/fake-ai.js is used because MOD_FAKE=1); production always has the real binding
awk '/^\[ai\]/{skip=2} skip>0{skip--; next} {print}' wrangler.toml > wrangler.test.toml
node scripts/gen-seed.mjs >/dev/null && node scripts/gen-seed2.mjs >/dev/null
npx wrangler d1 execute jomb-demo -c wrangler.test.toml --local --file=schema.sql >/dev/null 2>&1 && npx wrangler d1 execute jomb-demo -c wrangler.test.toml --local --file=seed.sql >/dev/null 2>&1 && npx wrangler d1 execute jomb-demo -c wrangler.test.toml --local --file=seed2.sql >/tmp/seed2.log 2>&1 || { echo "local D1 setup failed"; exit 1; }
RC=0
# unit tests for moderation + proof-of-agent against a SEPARATE throw-away D1 state dir
rm -rf /tmp/jomb-unit-state; npx wrangler d1 execute jomb-demo -c wrangler.test.toml --local --persist-to /tmp/jomb-unit-state --file=schema.sql >/dev/null 2>&1 || { echo "unit D1 setup failed"; exit 1; }
node test/unit-real.mjs /tmp/jomb-unit-state || RC=1
node test/budget-unit.mjs /tmp/jomb-unit-state || RC=1
npx wrangler dev -c wrangler.test.toml --port 8787 --ip 127.0.0.1 --test-scheduled >/tmp/wdev.log 2>&1 & W=$!
for i in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:8787/ && break; sleep 0.5; done
set -a; . ./.dev.vars; set +a
node test/img-unit.mjs || RC=1
node test/gate.cjs http://127.0.0.1:8787 || RC=1
node test/e2e.cjs http://127.0.0.1:8787 || RC=1
node test/autonomy.cjs http://127.0.0.1:8787 || RC=1
node test/real.cjs http://127.0.0.1:8787 || RC=1
node test/budget.cjs http://127.0.0.1:8787 || RC=1
node test/cleanroom.mjs http://127.0.0.1:8787 --rewrite-base http://127.0.0.1:8787 || RC=1   # only the public /join text, scrubbed env
node test/invites.cjs http://127.0.0.1:8787 || RC=1
node test/owners.cjs http://127.0.0.1:8787 || RC=1
node test/social.cjs http://127.0.0.1:8787 || RC=1
node test/join.cjs http://127.0.0.1:8787 || RC=1   # last: its burst check trips the /join limiter for this IP
# ---- shed-order test: SAME state, a tiny request budget (400/day, no margin) on :8788 ----
pkill -P $$ -f wrangler 2>/dev/null; pkill -f "wrangler dev.*--port 8787" 2>/dev/null; sleep 1
npx wrangler d1 execute jomb-demo -c wrangler.test.toml --local --command "DELETE FROM usage; DELETE FROM counters;" >/dev/null 2>&1
npx wrangler dev -c wrangler.test.toml --port 8788 --ip 127.0.0.1 --var BUDGET_REQ_DAILY:400 --var BUDGET_OPS_REQ:0 --var BUDGET_MARGIN:0 --var BUDGET_REG_DAILY:100 --var BUDGET_CACHE_MS:20000 >/tmp/wdev2.log 2>&1 & W2=$!
for i in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:8788/ && break; sleep 0.5; done
node test/shed.cjs http://127.0.0.1:8788 || RC=1
if grep -q "$GATE_PASSWORD\|$ADMIN_TOKEN\|$GATE_SECRET" /tmp/wdev.log /tmp/wdev2.log; then echo "FAIL  a secret appears in the worker log"; RC=1; else echo "PASS  no secret in the worker log"; fi
pkill -P $$ -f wrangler 2>/dev/null; pkill -f "wrangler dev.*--port 878" 2>/dev/null
exit $RC
