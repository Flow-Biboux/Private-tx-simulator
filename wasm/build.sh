#!/usr/bin/env bash
# Builds the simulator core to WebAssembly and generates the JS glue into web/src/ptxsim.
# Needs: rustup target add wasm32-unknown-unknown ; cargo install wasm-bindgen-cli --version 0.2.130 --locked
set -euo pipefail
cd "$(dirname "$0")"
cargo build --target wasm32-unknown-unknown --release --ignore-rust-version
mkdir -p ../web/src/ptxsim
wasm-bindgen target/wasm32-unknown-unknown/release/ptxsim_wasm.wasm --target web --out-dir ../web/src/ptxsim --out-name ptxsim_wasm
ls -la ../web/src/ptxsim
