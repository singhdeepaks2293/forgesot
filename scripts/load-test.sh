#!/bin/sh
# Build release + run load test (10k devices / 100k IPs). See docs/load-test.md
set -e
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
cargo build --release
python3 scripts/load_test.py
