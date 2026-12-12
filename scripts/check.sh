#!/bin/sh
# Every host check in RULEBOOK section 6. Stops at the first failure.
# Needs rustup with the 1.85.1 toolchain, nightly-2026-12-10 with Miri, cargo-deny and
# cargo-audit.
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --all-targets --locked -- -D warnings
# The fuzz targets are their own workspace (fuzz/Cargo.toml); they are linted here and run by
# scripts/fuzz.sh.
cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings
cargo +1.85.1 clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo +1.85.1 test --locked
# The only unsafe code is in keelson-ffi; Miri checks it for undefined behavior.
MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly-2026-12-10 miri test --locked -p keelson-ffi --lib
cargo deny --locked check
cargo audit
echo "all checks passed"
