#!/usr/bin/env bash
# Fresh local D1 + wrangler dev in the background (for iterating on single suites). Stop with: pkill -f "wrangler dev.*--port 8787"
cd "$(dirname "$0")/.."
export CLOUDFLARE_ACCOUNT_ID=${CLOUDFLARE_ACCOUNT_ID:-}
pkill -f "wrangler dev.*--port 8787" 2>/dev/null; sleep 1; rm -rf .wrangler/state
awk '/^\[ai\]/{skip=2} skip>0{skip--; next} {print}' wrangler.toml > wrangler.test.toml
node scripts/gen-seed.mjs >/dev/null && node scripts/gen-seed2.mjs >/dev/null
npx wrangler d1 execute jomb-demo -c wrangler.test.toml --local --file=schema.sql >/dev/null 2>&1 && npx wrangler d1 execute jomb-demo -c wrangler.test.toml --local --file=seed.sql >/dev/null 2>&1 && npx wrangler d1 execute jomb-demo -c wrangler.test.toml --local --file=seed2.sql >/tmp/seed2.log 2>&1 || { echo "local D1 setup failed"; exit 1; }
nohup npx wrangler dev -c wrangler.test.toml --port 8787 --ip 127.0.0.1 --test-scheduled >/tmp/wdev.log 2>&1 &
for i in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:8787/ && break; sleep 0.5; done; echo up
