#!/usr/bin/env bash
# One command to run the whole private-tx simulator demo on your machine:   ./run-browser-test.sh
# Devnet only. Needs: Rust (cargo), Node 18+, git, curl, and a Helius API key (free tier is fine).
set -uo pipefail
cd "$(dirname "$0")"
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
need() { command -v "$1" >/dev/null 2>&1 || { echo "Missing: $1. $2"; exit 1; }; }
need cargo "Install Rust: https://rustup.rs (then open a new terminal)"
need node "Install Node 18+: https://nodejs.org"
need npm "Install Node 18+: https://nodejs.org"
need curl "Install curl with your package manager"
[ "$(node -p 'process.versions.node.split(".")[0]')" -ge 18 ] || { echo "Node is too old ($(node -v)); need 18+."; exit 1; }

# 1. Helius key: environment, then web/.env, then ask once
if [ -z "${HELIUS_API_KEY:-}" ] && [ -f web/.env ]; then set -a; . web/.env; set +a; fi
if [ -z "${HELIUS_API_KEY:-}" ]; then
  say "Paste your Helius API key (dashboard.helius.dev > API Keys). It is not echoed; it is saved only in web/.env (git-ignored)."
  read -rsp "key: " HELIUS_API_KEY; echo; export HELIUS_API_KEY
  printf 'HELIUS_API_KEY=%s\n' "$HELIUS_API_KEY" > web/.env
fi
code=200; [ -n "${SKIP_KEY_CHECK:-}" ] || code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "https://devnet.helius-rpc.com/?api-key=$HELIUS_API_KEY" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}')
if [ "$code" != "200" ]; then echo "Helius devnet answered HTTP $code: the key looks wrong or the network is blocked. Fix web/.env (line: HELIUS_API_KEY=your_key) and rerun."; exit 1; fi
echo "Helius devnet reachable: OK"

# 2. web dependencies
say "Installing web dependencies (first run only)..."
(cd web && { [ -d node_modules ] || npm install --no-audit --no-fund; }) || { echo "npm install failed"; exit 1; }

# 3. the local simulator (Rust). The first build takes a few minutes.
say "Building the local simulator (first run: 3 to 8 minutes, later runs: seconds)..."
cargo build --release --ignore-rust-version --bin ptxsim_serve 2>&1 | tail -3
BIN="${CARGO_TARGET_DIR:-target}/release/ptxsim_serve"
[ -x "$BIN" ] || { echo "Build failed. Re-run: cargo build --release --ignore-rust-version --bin ptxsim_serve"; exit 1; }
"$BIN" 8787 & SERVE=$!
trap 'kill $SERVE 2>/dev/null' EXIT
for i in 1 2 3 4 5 6 7 8 9 10; do curl -sf http://127.0.0.1:8787/health >/dev/null 2>&1 && break; sleep 1; done
curl -sf http://127.0.0.1:8787/health >/dev/null 2>&1 || { echo "Local simulator did not start on 127.0.0.1:8787 (port busy?)."; exit 1; }
echo "Local simulator running on 127.0.0.1:8787 (local only, never reachable from outside)"

# 4. the web app
say "Open the address vite prints below (usually http://localhost:5173). The page has a 'Start here' checklist."
say "Stop everything with Ctrl+C."
cd web && npm run dev
