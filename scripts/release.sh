#!/bin/sh
# Release tarball: binary + README + LICENSE + docs, with sha256.
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
VERSION="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"
cargo build --release
strip target/release/forgesot 2>/dev/null || true
STAGE="target/release-stage/forgesot-$VERSION"
rm -rf "$STAGE"; mkdir -p "$STAGE/docs" "$STAGE/scripts"
cp target/release/forgesot README.md LICENSE AGENTS.md "$STAGE/"
cp docs/*.md "$STAGE/docs/" 2>/dev/null || true
cp scripts/load_test.py scripts/load-test.sh scripts/backup-restore-drill.sh "$STAGE/scripts/"
cp Dockerfile docker-compose.yml "$STAGE/"
tar -czf "target/forgesot-$VERSION.tar.gz" -C target/release-stage "forgesot-$VERSION"
cd target && sha256sum "forgesot-$VERSION.tar.gz" | tee "forgesot-$VERSION.tar.gz.sha256"
ls -lh "forgesot-$VERSION.tar.gz"
